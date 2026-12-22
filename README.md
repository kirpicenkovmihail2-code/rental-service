# ВелоКик (`rental-service`)

Учебный веб-сервис проката велосипедов и электросамокатов (курсовой проект по дисциплине «Технологии и методы программирования»). Приложение реализует ролевую модель доступа, защиту персональных и платёжных данных, аудит событий безопасности и выгрузку обезличенных данных для аналитики в Yandex DataLens.

## Стек

* **Backend:** Python, Flask, Flask-SQLAlchemy, Flask-Login, Flask-Bcrypt, Flask-WTF, Flask-Limiter, `email-validator`
* **БД:** PostgreSQL (`psycopg2-binary`)
* **Безопасность и утилиты:** `cryptography` (Fernet), `python-dotenv`, `Faker`
* **Аналитика:** Yandex DataLens

## Структура проекта

```text
rental-service/
├── app/
│   ├── __init__.py          # Фабрика приложения Flask
│   ├── config.py            # Конфигурация и чтение переменных окружения
│   ├── extensions.py        # Инициализация расширений
│   ├── forms.py             # Формы и валидация (WTForms)
│   ├── models.py            # Модели SQLAlchemy
│   ├── routes/              # Маршруты: main, auth, client, staff, admin, api
│   ├── security/            # crypto.py, decorators.py, audit.py
│   ├── static/css/          # Стили (style.css)
│   └── templates/           # Jinja2-шаблоны по ролям и страницам ошибок
├── scripts/
│   ├── seed.py              # Заполнение БД тестовыми данными
│   └── export_for_datalens.py # Обезличенная выгрузка поездок в CSV
├── tests/
│   └── postman_collection.json # Коллекция запросов для проверки API
├── trips_datalens.csv       # Обезличенная выгрузка (5 500 поездок)
├── .env.example             # Шаблон переменных окружения
├── requirements.txt         # Зависимости Python
└── run.py                   # Точка входа
```

## Реализованные меры безопасности

* Хеширование паролей с помощью **Flask-Bcrypt**.
* Шифрование чувствительных полей (`cryptography` / Fernet, ключ `FERNET_KEY`) и токенизация платёжных данных (`TOKEN_HMAC_KEY`).
* Ролевая модель доступа (`client`, `staff`, `admin`) через декораторы в `app/security/decorators.py` и раздельные роуты.
* Bearer-токены для API на базе `URLSafeTimedSerializer` (`api-bearer-v1`).
* Валидация пользовательского ввода (WTForms и проверка JSON-полей в API).
* CSRF-защита и ограничение частоты запросов (**Flask-Limiter**, обработка `429`).
* Журнал аудита событий безопасности (`app/security/audit.py`, просмотр в панели администратора).
* Запуск с `debug=False` и опциональным локальным HTTPS (`SSL_ENABLED=true`, режим `adhoc`).

## Локальный запуск

1. Создайте и активируйте виртуальное окружение (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. Создайте файл `.env` из шаблона и заполните его:

```powershell
Copy-Item .env.example .env
```

Генерация ключей:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Основные переменные окружения (см. `.env.example`): `FLASK_APP`, `FLASK_DEBUG`, `SECRET_KEY`, `DATABASE_URL`, `FERNET_KEY`, `TOKEN_HMAC_KEY`, `SESSION_COOKIE_SECURE`, `RATELIMIT_STORAGE_URI` (опционально `SSL_ENABLED=true` для локального HTTPS).

3. Подготовьте БД PostgreSQL (должна существовать база, указанная в `DATABASE_URL`) и заполните её тестовыми данными:

```powershell
python scripts/seed.py
```

Демо-учётные записи для локальной проверки (используются в `tests/postman_collection.json`):

* Администратор: `admin@velokik.ru` / `AdminPass123!`
* Клиент: `client@velokik.ru` / `ClientPass123!`
* Остальные синтетические аккаунты (включая сотрудника) заданы в `scripts/seed.py`.

4. Запустите сервер:

```powershell
python run.py
```

Приложение будет доступно по адресу `http://127.0.0.1:5000`.

## Тестирование API

Импортируйте `tests/postman_collection.json` в Postman. В коллекции используются переменные `{{client_token}}` и `{{admin_token}}`, а также сценарии проверки валидации, авторизации и разграничения прав.

## Аналитика (Yandex DataLens)

Для аналитики отделена обезличенная выгрузка `trips_datalens.csv` (без ФИО, телефонов, почт и платёжных данных), сформированная скриптом:

```powershell
python scripts/export_for_datalens.py
```

На основе 5 500 записей поездок в Yandex DataLens собран интерактивный дашборд **«Аналитика ВелоКик»**:

* **Фильтры:** период, станция, тип транспорта.
* **KPI (по 4 831 завершённой поездке):** общая выручка (`1 329 990,50`), средняя длительность (`34,76 мин`), суммарный пробег (`41 791,01 км`), число завершённых поездок (`4 831`).
* **Графики:** динамика выручки по дням, распределение поездок по станциям, доля типов транспорта (`bike` / `scooter`).