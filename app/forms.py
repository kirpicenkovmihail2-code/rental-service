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

NAME_REGEX = r"^[А-Яа-яЁёA-Za-z\s\-]+$"
PHONE_REGEX = r"^\+?[0-9\s\-\(\)]{10,20}$"
DOC_REGEX = r"^[0-9A-Za-zА-Яа-яЁё\s\-]+$"
CODE_REGEX = r"^[A-Za-z0-9\-]+$"


def validate_password_strength(form, field):
    value = field.data or ""
    if not value:
        return
    if not re.search(r"[A-Za-zА-Яа-яЁё]", value) or not re.search(r"\d", value):
        raise ValidationError("Пароль должен содержать хотя бы одну букву и одну цифру.")


def validate_phone_digits(form, field):
    digits = re.sub(r"\D", "", field.data or "")
    if not (10 <= len(digits) <= 15):
        raise ValidationError("Телефон должен содержать от 10 до 15 цифр.")


def validate_doc_digits(form, field):
    digits = re.sub(r"\D", "", field.data or "")
    if len(digits) < 5:
        raise ValidationError("Номер документа должен содержать не менее 5 цифр.")


def validate_has_letter(form, field):
    value = (field.data or "").strip()
    if value and not re.search(r"[A-Za-zА-Яа-яЁё]", value):
        raise ValidationError("Поле должно содержать буквы, а не только цифры или символы.")


class RegisterForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(message="Укажите ФИО."),
            Length(min=3, max=120),
            Regexp(NAME_REGEX, message="ФИО может содержать только буквы, пробелы и дефис."),
        ],
        render_kw={"placeholder": "Иванов Иван Иванович", "maxlength": 120},
    )
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(message="Введите корректный email."), Length(max=255)],
        render_kw={"type": "email", "placeholder": "user@example.com", "maxlength": 255},
    )
    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(),
            Regexp(PHONE_REGEX, message="Допустимы только цифры, +, пробелы, скобки и дефис."),
            validate_phone_digits,
        ],
        render_kw={"type": "tel", "placeholder": "+7 999 123-45-67", "maxlength": 20},
    )
    driver_doc = StringField(
        "Документ (серия и номер паспорта или ВУ)",
        validators=[
            DataRequired(),
            Length(min=5, max=30),
            Regexp(DOC_REGEX, message="Допустимы только буквы, цифры, пробелы и дефис."),
            validate_doc_digits,
        ],
        render_kw={"placeholder": "3819 456789", "maxlength": 30},
    )
    password = PasswordField(
        "Пароль",
        validators=[DataRequired(), Length(min=8, max=128), validate_password_strength],
        render_kw={"placeholder": "Минимум 8 символов (буквы и цифры)"},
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
        render_kw={"type": "email"},
    )
    password = PasswordField("Пароль", validators=[DataRequired(), Length(max=128)])
    remember = BooleanField("Запомнить меня")
    submit = SubmitField("Войти")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField(
        "Текущий пароль",
        validators=[DataRequired(), Length(max=128)],
    )
    new_password = PasswordField(
        "Новый пароль",
        validators=[DataRequired(), Length(min=8, max=128), validate_password_strength],
        render_kw={"placeholder": "Минимум 8 символов (буквы и цифры)"},
    )
    confirm_password = PasswordField(
        "Повторите новый пароль",
        validators=[DataRequired(), EqualTo("new_password", message="Пароли не совпадают.")],
    )
    submit = SubmitField("Сохранить новый пароль")


class BindCardForm(FlaskForm):
    card_number = StringField(
        "Номер карты (16 цифр)",
        validators=[DataRequired(), Length(min=16, max=25)],
        render_kw={"inputmode": "numeric", "placeholder": "4242 4242 4242 4242"},
    )
    exp_month_year = StringField(
        "Срок действия (MM/YY)",
        validators=[
            DataRequired(),
            Regexp(r"^(0[1-9]|1[0-2])/\d{2}$", message="Формат срока: MM/YY (например, 12/28)."),
        ],
        render_kw={"placeholder": "12/28", "maxlength": 5},
    )
    cvv = PasswordField(
        "CVV (не сохраняется)",
        validators=[
            DataRequired(),
            Regexp(r"^\d{3,4}$", message="CVV должен состоять из 3 или 4 цифр."),
        ],
        render_kw={"inputmode": "numeric", "maxlength": 4},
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
        validators=[Optional(), NumberRange(min=0, max=200, message="Значение от 0 до 200 км.")],
        render_kw={"type": "number", "step": "0.01", "min": "0", "max": "200"},
    )
    submit = SubmitField("Завершить поездку")


class VehicleForm(FlaskForm):
    code = StringField(
        "Код ТС (напр. SC-0050)",
        validators=[
            DataRequired(),
            Length(min=2, max=20),
            Regexp(CODE_REGEX, message="Только латинские буквы, цифры и дефис."),
        ],
    )
    vehicle_type = SelectField(
        "Тип",
        choices=[("scooter", "Самокат"), ("bike", "Велосипед")],
        validators=[DataRequired()],
    )
    model = StringField(
        "Модель",
        validators=[DataRequired(), Length(min=2, max=100), validate_has_letter],
    )
    battery_pct = IntegerField(
        "Заряд батареи (%)",
        validators=[Optional(), NumberRange(min=0, max=100, message="Введите целое число от 0 до 100.")],
        render_kw={"type": "number", "min": "0", "max": "100", "step": "1"},
    )
    station_name = StringField(
        "Станция / точка проката",
        validators=[DataRequired(), Length(min=2, max=120), validate_has_letter],
    )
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
    name = StringField(
        "Название тарифа",
        validators=[DataRequired(), Length(min=2, max=100), validate_has_letter],
    )
    vehicle_type = SelectField(
        "Тип транспорта",
        choices=[("scooter", "Самокат"), ("bike", "Велосипед")],
        validators=[DataRequired()],
    )
    unlock_fee = DecimalField(
        "Старт (₽)",
        places=2,
        validators=[DataRequired(), NumberRange(min=0, max=5000)],
        render_kw={"type": "number", "step": "0.01", "min": "0", "max": "5000"},
    )
    price_per_minute = DecimalField(
        "Цена за минуту (₽)",
        places=2,
        validators=[DataRequired(), NumberRange(min=0, max=500)],
        render_kw={"type": "number", "step": "0.01", "min": "0", "max": "500"},
    )
    deposit_amount = DecimalField(
        "Залог (₽)",
        places=2,
        validators=[DataRequired(), NumberRange(min=0, max=50000)],
        render_kw={"type": "number", "step": "0.01", "min": "0", "max": "50000"},
    )
    description = StringField("Описание", validators=[Optional(), Length(max=255)])
    is_active = BooleanField("Активен", default=True)
    submit = SubmitField("Сохранить тариф")


class AdminCreateUserForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(),
            Length(min=3, max=120),
            Regexp(NAME_REGEX, message="ФИО может содержать только буквы, пробелы и дефис."),
        ],
        render_kw={"placeholder": "Петров Пётр Петрович"},
    )
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(message="Введите корректный email."), Length(max=255)],
        render_kw={"type": "email", "placeholder": "newuser@velokik.ru"},
    )
    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(),
            Regexp(PHONE_REGEX, message="Допустимы только цифры, +, пробелы, скобки и дефис."),
            validate_phone_digits,
        ],
        render_kw={"type": "tel", "placeholder": "+7 999 123-45-67"},
    )
    driver_doc = StringField(
        "Документ (паспорт / ВУ)",
        validators=[
            DataRequired(),
            Length(min=5, max=30),
            Regexp(DOC_REGEX, message="Допустимы только буквы, цифры, пробелы и дефис."),
            validate_doc_digits,
        ],
        render_kw={"placeholder": "3819 654321"},
    )
    role = SelectField(
        "Роль",
        choices=[
            ("client", "Клиент"),
            ("staff", "Сотрудник"),
            ("admin", "Администратор"),
        ],
        validators=[DataRequired()],
    )
    password = PasswordField(
        "Пароль",
        validators=[DataRequired(), Length(min=8, max=128), validate_password_strength],
        render_kw={"placeholder": "Минимум 8 символов (буквы и цифры)"},
    )
    is_active = BooleanField("Аккаунт активен", default=True)
    submit = SubmitField("Создать пользователя")


class AdminEditUserForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(),
            Length(min=3, max=120),
            Regexp(NAME_REGEX, message="ФИО может содержать только буквы, пробелы и дефис."),
        ],
    )
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(message="Введите корректный email."), Length(max=255)],
        render_kw={"type": "email"},
    )
    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(),
            Regexp(PHONE_REGEX, message="Допустимы только цифры, +, пробелы, скобки и дефис."),
            validate_phone_digits,
        ],
        render_kw={"type": "tel"},
    )
    driver_doc = StringField(
        "Документ (паспорт / ВУ)",
        validators=[
            DataRequired(),
            Length(min=5, max=30),
            Regexp(DOC_REGEX, message="Допустимы только буквы, цифры, пробелы и дефис."),
            validate_doc_digits,
        ],
    )
    role = SelectField(
        "Роль",
        choices=[
            ("client", "Клиент"),
            ("staff", "Сотрудник"),
            ("admin", "Администратор"),
        ],
        validators=[DataRequired()],
    )
    new_password = PasswordField(
        "Новый пароль (оставьте пустым, чтобы не менять)",
        validators=[Optional(), Length(min=8, max=128), validate_password_strength],
        render_kw={"placeholder": "Заполните только для смены пароля"},
    )
    is_active = BooleanField("Аккаунт активен", default=True)
    submit = SubmitField("Сохранить изменения")


UserRoleForm = AdminEditUserForm
