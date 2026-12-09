"""WTForms for read-only Audit Log and Login Attempt filtering."""

from flask_wtf import FlaskForm
from wtforms import DateField, SelectField, StringField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import Length, Optional


def _coerce_str_or_empty(val) -> str:
    if val is None:
        return ""
    return str(val)


OUTCOME_CHOICES = [
    SelectChoice("", "All Outcomes"),
    SelectChoice("SUCCESS", "SUCCESS"),
    SelectChoice("FAILURE", "FAILURE"),
    SelectChoice("DENIED", "DENIED"),
]

LOGIN_STATUS_CHOICES = [
    SelectChoice("", "All Attempts"),
    SelectChoice("failed", "Failed Only"),
    SelectChoice("success", "Successful Only"),
    SelectChoice("lockout_triggered", "Lockout Triggered"),
    SelectChoice("locked_accounts", "Currently Locked Accounts"),
]


class AuditFilterForm(FlaskForm):
    """Server-side validated filter form for Audit Logs (GET)."""

    class Meta:
        csrf = False

    username = StringField("Username", validators=[Optional(), Length(max=64)])
    action = SelectField(
        "Event Type",
        coerce=_coerce_str_or_empty,
        choices=[SelectChoice("", "All Event Types")],
        default="",
        validators=[Optional()],
    )
    outcome = SelectField(
        "Outcome",
        coerce=_coerce_str_or_empty,
        choices=OUTCOME_CHOICES,
        default="",
        validators=[Optional()],
    )
    reference = StringField(
        "Case / Evidence / Target Ref",
        validators=[Optional(), Length(max=100)],
    )
    date_from = DateField("From Date", format="%Y-%m-%d", validators=[Optional()])
    date_to = DateField("To Date", format="%Y-%m-%d", validators=[Optional()])


class LoginAttemptFilterForm(FlaskForm):
    """Server-side validated filter form for Login Attempts (GET)."""

    class Meta:
        csrf = False

    username = StringField("Username Attempted", validators=[Optional(), Length(max=64)])
    status = SelectField(
        "Attempt Filter",
        coerce=_coerce_str_or_empty,
        choices=LOGIN_STATUS_CHOICES,
        default="",
        validators=[Optional()],
    )
    date_from = DateField("From Date", format="%Y-%m-%d", validators=[Optional()])
    date_to = DateField("To Date", format="%Y-%m-%d", validators=[Optional()])
