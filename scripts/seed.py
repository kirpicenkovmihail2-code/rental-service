"""Заполнение PostgreSQL тестовыми данными (5 500+ поездок, пользователи, карты, логи)."""
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from faker import Faker
from app import create_app
from app.extensions import bcrypt, db
from app.models import PaymentCard, SecurityLog, Tariff, Trip, User, Vehicle
from app.security import (
    compute_card_fingerprint,
    encrypt_text,
    generate_payment_token,
    mask_card_number,
)

fake = Faker("ru_RU")
random.seed(42)

STATIONS = [
    "Красная площадь",
    "ТЦ Central Park",
    "Парк Боева дача",
    "ЮЗГУ (ул. 50 лет Октября)",
    "ТЦ МегаГРИНН",
    "Ж/д вокзал",
    "ТЦ Европа-10",
    "Проспект Победы",
    "Улица Ленина, 77",
    "Парк КЗТЗ",
]

SCOOTER_MODELS = ["Ninebot Max G30", "Xiaomi Pro 2", "Ninebot F40", "Kugoo M4 Pro"]
BIKE_MODELS = ["Stels Navigator 500", "Forward Sporting", "Format 1413", "Shulz Hopper 3"]
COMMENTS = [
    None,
    None,
    None,
    "Быстрая поездка до пары",
    "Отличный заряд, едет ровно",
    "Небольшая очередь на станции",
    "Всё супер, тормоза в порядке",
    "Поездка через парк",
]


def _rand_phone() -> str:
    return f"+7 9{random.randint(10, 99)} {random.randint(100, 999)}-{random.randint(10, 99)}-{random.randint(10, 99)}"


def _rand_doc() -> str:
    return f"38{random.randint(10, 25)} {random.randint(100000, 999999)}"


def _luhn_card(prefix: str = "424242") -> str:
    body = prefix + "".join(str(random.randint(0, 9)) for _ in range(15 - len(prefix)))
    total = 0
    for idx, ch in enumerate(reversed(body)):
        n = int(ch)
        if idx % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    check = (10 - (total % 10)) % 10
    return body + str(check)


def seed_all(target_trips: int = 5500):
    app = create_app()
    with app.app_context():
        db.create_all()

        # 1. Тарифы
        tariffs_data = [
            ("Самокат Базовый", "scooter", Decimal("50.00"), Decimal("7.50"), Decimal("500.00"), "Поминутный тариф для города"),
            ("Самокат Плюс", "scooter", Decimal("0.00"), Decimal("9.50"), Decimal("500.00"), "Бесплатный старт на короткие поездки"),
            ("Велосипед Городской", "bike", Decimal("30.00"), Decimal("4.50"), Decimal("300.00"), "Экономичная прогулка на велосипеде"),
            ("Велосипед Спорт", "bike", Decimal("60.00"), Decimal("6.00"), Decimal("700.00"), "Ускоренные городские модели"),
        ]
        tariffs = []
        for name, vtype, unlock, rate, dep, desc in tariffs_data:
            existing = db.session.scalar(db.select(Tariff).filter_by(name=name))
            if not existing:
                existing = Tariff(
                    name=name,
                    vehicle_type=vtype,
                    unlock_fee=unlock,
                    price_per_minute=rate,
                    deposit_amount=dep,
                    description=desc,
                    is_active=True,
                )
                db.session.add(existing)
            tariffs.append(existing)
        db.session.commit()

        scooter_tariffs = [t for t in tariffs if t.vehicle_type == "scooter"]
        bike_tariffs = [t for t in tariffs if t.vehicle_type == "bike"]

        # 2. Транспорт (60 ед.)
        existing_vehicles = db.session.scalar(db.select(db.func.count(Vehicle.id))) or 0
        if existing_vehicles < 60:
            for i in range(1, 37):
                code = f"SC-{i:04d}"
                if not db.session.scalar(db.select(Vehicle).filter_by(code=code)):
                    db.session.add(
                        Vehicle(
                            code=code,
                            vehicle_type="scooter",
                            model=random.choice(SCOOTER_MODELS),
                            battery_pct=random.randint(25, 100),
                            station_name=random.choice(STATIONS),
                            status=Vehicle.STATUS_MAINTENANCE if i % 15 == 0 else Vehicle.STATUS_AVAILABLE,
                            tariff_id=random.choice(scooter_tariffs).id,
                        )
                    )
            for i in range(1, 25):
                code = f"BK-{i:04d}"
                if not db.session.scalar(db.select(Vehicle).filter_by(code=code)):
                    db.session.add(
                        Vehicle(
                            code=code,
                            vehicle_type="bike",
                            model=random.choice(BIKE_MODELS),
                            battery_pct=None,
                            station_name=random.choice(STATIONS),
                            status=Vehicle.STATUS_MAINTENANCE if i % 12 == 0 else Vehicle.STATUS_AVAILABLE,
                            tariff_id=random.choice(bike_tariffs).id,
                        )
                    )
            db.session.commit()
        vehicles = db.session.scalars(db.select(Vehicle)).all()

        # 3. Учётные записи (админ, сотрудник, демо-клиент + 80 клиентов)
        demo_accounts = [
            ("admin@velokik.ru", "AdminPass123!", "Администратор Системы", "admin"),
            ("staff@velokik.ru", "StaffPass123!", "Смирнов Алексей Петрович", "staff"),
            ("client@velokik.ru", "ClientPass123!", "Кирпиченков Михаил Владимирович", "client"),
        ]
        for email, pwd, fio, role in demo_accounts:
            if not db.session.scalar(db.select(User).filter_by(email=email)):
                db.session.add(
                    User(
                        email=email,
                        full_name_enc=encrypt_text(fio),
                        phone_enc=encrypt_text(_rand_phone()),
                        driver_doc_enc=encrypt_text(_rand_doc()),
                        password_hash=bcrypt.generate_password_hash(pwd).decode("utf-8"),
                        role=role,
                        is_active=True,
                    )
                )
        db.session.commit()

        shared_client_hash = bcrypt.generate_password_hash("UserPass123!").decode("utf-8")
        client_count = db.session.scalar(
            db.select(db.func.count(User.id)).filter_by(role=User.ROLE_CLIENT)
        ) or 0
        for idx in range(client_count, 81):
            email = f"user{idx}@velokik.ru"
            if not db.session.scalar(db.select(User).filter_by(email=email)):
                raw_name = fake.name()
                safe_name = "".join(ch for ch in raw_name if ch.isalpha() or ch in " -") or "Иванов Иван"
                db.session.add(
                    User(
                        email=email,
                        full_name_enc=encrypt_text(safe_name),
                        phone_enc=encrypt_text(_rand_phone()),
                        driver_doc_enc=encrypt_text(_rand_doc()),
                        password_hash=shared_client_hash,
                        role=User.ROLE_CLIENT,
                        is_active=True,
                    )
                )
        db.session.commit()

        clients = db.session.scalars(db.select(User).filter_by(role=User.ROLE_CLIENT)).all()

        # 4. Токенизированные карты (без хранения PAN и CVV!)
        demo_client = db.session.scalar(db.select(User).filter_by(email="client@velokik.ru"))
        if demo_client and not db.session.scalar(
            db.select(PaymentCard).filter_by(user_id=demo_client.id)
        ):
            for num, brand, is_def in [
                ("4242424242424242", "Visa", True),
                ("2200700700000002", "Mir", False),
            ]:
                db.session.add(
                    PaymentCard(
                        user_id=demo_client.id,
                        card_mask=mask_card_number(num),
                        card_brand=brand,
                        exp_month_year="12/28",
                        encrypted_token=encrypt_text(generate_payment_token()),
                        token_fingerprint=compute_card_fingerprint(demo_client.id, num),
                        is_default=is_def,
                    )
                )
            db.session.commit()

        cards_by_user = {}
        for u in clients:
            existing_card = db.session.scalar(
                db.select(PaymentCard).filter_by(user_id=u.id)
            )
            if not existing_card:
                prefix = random.choice(["424242", "220070", "555555"])
                brand = "Visa" if prefix.startswith("4") else ("Mir" if prefix.startswith("2200") else "Mastercard")
                num = _luhn_card(prefix)
                existing_card = PaymentCard(
                    user_id=u.id,
                    card_mask=mask_card_number(num),
                    card_brand=brand,
                    exp_month_year=f"{random.randint(1,12):02d}/{random.randint(27,30)}",
                    encrypted_token=encrypt_text(generate_payment_token()),
                    token_fingerprint=compute_card_fingerprint(u.id, num),
                    is_default=True,
                )
                db.session.add(existing_card)
                db.session.flush()
            cards_by_user[u.id] = existing_card.id
        db.session.commit()

        # 5. Поездки (5 500+ записей)
        existing_trips = db.session.scalar(db.select(db.func.count(Trip.id))) or 0
        to_create = max(0, target_trips - existing_trips)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        batch = []
        for i in range(to_create):
            u = random.choice(clients)
            v = random.choice(vehicles)
            t = next(item for item in tariffs if item.id == v.tariff_id)
            days_ago = random.randint(0, 89)
            hour = random.choices(range(7, 23), weights=[1, 2, 3, 2, 2, 3, 4, 4, 5, 6, 7, 7, 6, 4, 3, 2])[0]
            created = now - timedelta(days=days_ago, minutes=random.randint(0, 59))
            created = created.replace(hour=hour, second=random.randint(0, 59), microsecond=0)

            roll = random.random()
            if roll < 0.88:
                status = Trip.STATUS_COMPLETED
                minutes = random.randint(5, 65)
                speed_km_min = 0.28 if v.vehicle_type == "scooter" else 0.22
                distance = Decimal(str(round(minutes * speed_km_min * random.uniform(0.7, 1.25), 2)))
                cost = (t.unlock_fee + t.price_per_minute * Decimal(minutes)).quantize(Decimal("0.01"))
                started = created + timedelta(minutes=1)
                ended = started + timedelta(minutes=minutes)
            else:
                status = Trip.STATUS_CANCELLED
                minutes = 0
                distance = Decimal("0.00")
                cost = Decimal("0.00")
                started = None
                ended = None

            batch.append(
                Trip(
                    user_id=u.id,
                    vehicle_id=v.id,
                    tariff_id=t.id,
                    payment_card_id=cards_by_user.get(u.id),
                    status=status,
                    started_at=started,
                    ended_at=ended,
                    duration_minutes=minutes,
                    distance_km=distance,
                    total_cost=cost,
                    comment=random.choice(COMMENTS),
                    created_at=created,
                )
            )
            if len(batch) >= 500:
                db.session.bulk_save_objects(batch)
                db.session.commit()
                batch.clear()
        if batch:
            db.session.bulk_save_objects(batch)
            db.session.commit()

        # 6. Стартовые записи журнала безопасности
        existing_logs = db.session.scalar(db.select(db.func.count(SecurityLog.id))) or 0
        if existing_logs == 0:
            admin = db.session.scalar(db.select(User).filter_by(email="admin@velokik.ru"))
            db.session.add_all(
                [
                    SecurityLog(
                        user_id=admin.id if admin else None,
                        event_type="SYSTEM_INIT",
                        severity="INFO",
                        ip_address="127.0.0.1",
                        endpoint="/seed",
                        details=f"Инициализация БД: загружено {target_trips} поездок и токенизированных карт",
                    ),
                    SecurityLog(
                        user_id=demo_client.id if demo_client else None,
                        event_type="CARD_BOUND",
                        severity="INFO",
                        ip_address="127.0.0.1",
                        endpoint="/client/cards",
                        details="Привязана тестовая карта Visa **** 4242 (токен зашифрован Fernet)",
                    ),
                    SecurityLog(
                        user_id=None,
                        event_type="LOGIN_FAIL",
                        severity="WARNING",
                        ip_address="192.168.1.45",
                        endpoint="/auth/login",
                        details="Демонстрационная запись: неверный пароль для unknown@example.com",
                    ),
                ]
            )
            db.session.commit()

        total_trips = db.session.scalar(db.select(db.func.count(Trip.id)))
        total_users = db.session.scalar(db.select(db.func.count(User.id)))
        total_cards = db.session.scalar(db.select(db.func.count(PaymentCard.id)))
        print(f"SEED DONE! users={total_users}, vehicles={len(vehicles)}, cards={total_cards}, trips={total_trips}")
        print("Demo accounts:")
        print("  admin@velokik.ru  / AdminPass123!   (Администратор)")
        print("  staff@velokik.ru  / StaffPass123!   (Сотрудник)")
        print("  client@velokik.ru / ClientPass123!  (Клиент с 2 картами)")


if __name__ == "__main__":
    seed_all()
