"""WTForms for Case registration, editing, investigator assignment, and status changes."""

from flask_wtf import FlaskForm
from wtforms import (
    DateTimeLocalField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Regexp

from app.models.case import (
    CASE_STATUS_LABELS,
    VALID_CASE_PRIORITIES,
    VALID_CASE_STATUSES,
)


PRIORITY_CHOICES = [SelectChoice(p, p.title()) for p in VALID_CASE_PRIORITIES]
STATUS_CHOICES = [SelectChoice(s, CASE_STATUS_LABELS[s]) for s in VALID_CASE_STATUSES]


def _coerce_int_or_zero(val) -> int:
    if val in (None, ""):
        return 0
    return int(val)


class CreateCaseForm(FlaskForm):
    """Form for Police Station Staff to register a new crime case."""

    case_number = StringField(
        "Case Number",
        validators=[
            DataRequired(message="Case number is required."),
            Length(min=3, max=50),
            Regexp(
                r"^[A-Za-z0-9_-]+$",
                message="Case number may contain only letters, numbers, hyphens, and underscores.",
            ),
        ],
    )
    title = StringField(
        "Case Title",
        validators=[DataRequired(message="Case title is required."), Length(min=3, max=200)],
    )
    crime_type = StringField(
        "Crime Category / Type",
        validators=[DataRequired(message="Crime category is required."), Length(min=2, max=100)],
    )
    incident_date = DateTimeLocalField(
        "Incident Date & Time",
        format="%Y-%m-%dT%H:%M",
        validators=[DataRequired(message="Incident date and time are required.")],
    )
    location = StringField(
        "Incident Location",
        validators=[DataRequired(message="Incident location is required."), Length(min=2, max=255)],
    )
    police_station = StringField(
        "Police Station",
        validators=[DataRequired(message="Police station information is required."), Length(min=2, max=150)],
    )
    priority = SelectField(
        "Priority",
        choices=PRIORITY_CHOICES,
        default="MEDIUM",
        validators=[DataRequired()],
    )
    assigned_investigator_id = SelectField(
        "Assign Investigator (Optional)",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- Unassigned --")],
    )
    description = TextAreaField(
        "Case Description",
        validators=[DataRequired(message="Case description is required."), Length(min=5)],
    )
    submit = SubmitField("Register Case")


class EditCaseForm(FlaskForm):
    """Form for editing mutable case metadata."""

    title = StringField(
        "Case Title",
        validators=[DataRequired(message="Case title is required."), Length(min=3, max=200)],
    )
    crime_type = StringField(
        "Crime Category / Type",
        validators=[DataRequired(message="Crime category is required."), Length(min=2, max=100)],
    )
    incident_date = DateTimeLocalField(
        "Incident Date & Time",
        format="%Y-%m-%dT%H:%M",
        validators=[DataRequired(message="Incident date and time are required.")],
    )
    location = StringField(
        "Incident Location",
        validators=[DataRequired(message="Incident location is required."), Length(min=2, max=255)],
    )
    police_station = StringField(
        "Police Station",
        validators=[DataRequired(message="Police station information is required."), Length(min=2, max=150)],
    )
    priority = SelectField(
        "Priority",
        choices=PRIORITY_CHOICES,
        validators=[DataRequired()],
    )
    description = TextAreaField(
        "Case Description",
        validators=[DataRequired(message="Case description is required."), Length(min=5)],
    )
    submit = SubmitField("Save Case Changes")


class AssignInvestigatorForm(FlaskForm):
    """Form for assigning or reassigning an investigator to a case."""

    investigator_id = SelectField(
        "Investigator",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- Unassigned --")],
    )
    submit = SubmitField("Update Assignment")


class CaseStatusForm(FlaskForm):
    """Form for changing case lifecycle status."""

    status = SelectField(
        "New Case Status",
        choices=STATUS_CHOICES,
        validators=[DataRequired()],
    )
    submit = SubmitField("Update Status")
