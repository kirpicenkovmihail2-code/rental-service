import re
from datetime import datetime, timezone
from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    DecimalField,
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import (
    DataRequired,
    Email,
    EqualTo,
    Length,
    NumberRange,
    Optional,
    Regexp,
    ValidationError,
)
from app.security.crypto import luhn_check, normalize_card_number


def validate_password_strength(form, field):
    value = field.data or ""
    if not re.search(r"[A-Za-zА-Яа-я]", value) or not re.search(r"\d", value):
        raise ValidationError("Пароль должен содержать хотя бы одну букву и одну цифру.")


class RegisterForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[DataRequired(), Length(min=3, max=120)],
    )
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(message="Введите корректный email."), Length(max=255)],
    )
    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(),
            Regexp(
                r"^\+?[0-9\s\-\(\)]{10,20}$",
                message="Введите корректный номер телефона (например, +7 999 123-45-67).",
            ),
        ],
    )
    driver_doc = StringField(
        "Документ (серия и номер паспорта или ВУ)",
        validators=[DataRequired(), Length(min=5, max=30)],
    )
    password = PasswordField(
        "Пароль",
        validators=[DataRequired(), Length(min=8, max=128), validate_password_strength],
    )
    confirm_password = PasswordField(
        "Повторите пароль",
        validators=[DataRequired(), EqualTo("password", message="Пароли не совпадают.")],
    )
    submit = SubmitField("Зарегистрироваться")


class LoginForm(FlaskForm):
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(message="Введите корректный email."), Length(max=255)],
    )
    password = PasswordField("Пароль", validators=[DataRequired(), Length(max=128)])
    remember = BooleanField("Запомнить меня")
    submit = SubmitField("Войти")


class BindCardForm(FlaskForm):
    card_number = StringField(
        "Номер карты (16 цифр)",
        validators=[DataRequired(), Length(min=16, max=25)],
    )
    exp_month_year = StringField(
        "Срок действия (MM/YY)",
        validators=[
            DataRequired(),
            Regexp(r"^(0[1-9]|1[0-2])/\d{2}$", message="Формат срока: MM/YY (например, 12/28)."),
        ],
    )
    cvv = PasswordField(
        "CVV (не сохраняется)",
        validators=[
            DataRequired(),
            Regexp(r"^\d{3,4}$", message="CVV должен состоять из 3 или 4 цифр."),
        ],
    )
    is_default = BooleanField("Сделать основной картой", default=True)
    submit = SubmitField("Привязать карту")

    def validate_card_number(self, field):
        digits = normalize_card_number(field.data)
        if not luhn_check(digits):
            raise ValidationError(
                "Некорректный номер карты (не прошёл проверку Луна). "
                "Тестовые карты: 4242 4242 4242 4242 или 2200 7007 0000 0002."
            )

    def validate_exp_month_year(self, field):
        raw = field.data or ""
        if not re.match(r"^(0[1-9]|1[0-2])/\d{2}$", raw):
            return
        mm, yy = raw.split("/")
        now = datetime.now(timezone.utc)
        exp_year = 2000 + int(yy)
        exp_month = int(mm)
        if (exp_year, exp_month) < (now.year, now.month):
            raise ValidationError("Срок действия карты уже истёк.")


class BookingForm(FlaskForm):
    payment_card_id = SelectField("Карта для оплаты", coerce=int, validators=[DataRequired()])
    comment = TextAreaField(
        "Комментарий к бронированию (необязательно)",
        validators=[Optional(), Length(max=500)],
    )
    submit = SubmitField("Забронировать")


class FinishTripForm(FlaskForm):
    distance_km = DecimalField(
        "Пройденное расстояние (км)",
        places=2,
        validators=[Optional(), NumberRange(min=0, max=200)],
    )
    submit = SubmitField("Завершить поездку")


class VehicleForm(FlaskForm):
    code = StringField("Код ТС (напр. SC-0050)", validators=[DataRequired(), Length(max=20)])
    vehicle_type = SelectField(
        "Тип",
        choices=[("scooter", "Самокат"), ("bike", "Велосипед")],
        validators=[DataRequired()],
    )
    model = StringField("Модель", validators=[DataRequired(), Length(max=100)])
    battery_pct = IntegerField(
        "Заряд батареи (%)",
        validators=[Optional(), NumberRange(min=0, max=100)],
    )
    station_name = StringField("Станция / точка проката", validators=[DataRequired(), Length(max=120)])
    status = SelectField(
        "Статус",
        choices=[
            ("available", "Доступен"),
            ("booked", "Забронирован"),
            ("in_use", "В поездке"),
            ("maintenance", "На ТО"),
        ],
        validators=[DataRequired()],
    )
    tariff_id = SelectField("Тариф", coerce=int, validators=[DataRequired()])
    submit = SubmitField("Сохранить")


class TariffForm(FlaskForm):
    name = StringField("Название тарифа", validators=[DataRequired(), Length(max=100)])
    vehicle_type = SelectField(
        "Тип транспорта",
        choices=[("scooter", "Самокат"), ("bike", "Велосипед")],
        validators=[DataRequired()],
    )
    unlock_fee = DecimalField(
        "Старт (₽)", places=2, validators=[DataRequired(), NumberRange(min=0, max=5000)]
    )
    price_per_minute = DecimalField(
        "Цена за минуту (₽)", places=2, validators=[DataRequired(), NumberRange(min=0, max=500)]
    )
    deposit_amount = DecimalField(
        "Залог (₽)", places=2, validators=[DataRequired(), NumberRange(min=0, max=50000)]
    )
    description = StringField("Описание", validators=[Optional(), Length(max=255)])
    is_active = BooleanField("Активен", default=True)
    submit = SubmitField("Сохранить тариф")


class UserRoleForm(FlaskForm):
    role = SelectField(
        "Роль",
        choices=[
            ("client", "Клиент"),
            ("staff", "Сотрудник"),
            ("admin", "Администратор"),
        ],
        validators=[DataRequired()],
    )
    is_active = BooleanField("Аккаунт активен", default=True)
    submit = SubmitField("Обновить")