"""WTForms for Suspect registration and editing."""

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    DateField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Optional, Regexp

from app.models.case import SUSPECT_STATUS_LABELS, VALID_SUSPECT_STATUSES


SUSPECT_STATUS_CHOICES = [
    SelectChoice(s, SUSPECT_STATUS_LABELS[s]) for s in VALID_SUSPECT_STATUSES
]

GENDER_CHOICES = [
    SelectChoice("", "-- Not Specified --"),
    SelectChoice("Male", "Male"),
    SelectChoice("Female", "Female"),
    SelectChoice("Other", "Other"),
]


class CreateSuspectForm(FlaskForm):
    """Form for registering a new suspect linked to an existing case."""

    suspect_code = StringField(
        "Suspect ID",
        validators=[
            DataRequired(message="Suspect ID is required."),
            Length(min=3, max=50),
            Regexp(
                r"^[A-Za-z0-9_-]+$",
                message="Suspect ID may contain only letters, numbers, hyphens, and underscores.",
            ),
        ],
    )
    case_id = SelectField(
        "Associated Case",
        coerce=int,
        validators=[DataRequired(message="An associated case must be selected.")],
    )
    full_name = StringField(
        "Suspect Full Name",
        validators=[DataRequired(message="Suspect name is required."), Length(min=2, max=120)],
    )
    alias = StringField("Alias (Optional)", validators=[Optional(), Length(max=100)])
    date_of_birth = DateField(
        "Date of Birth (Optional)",
        format="%Y-%m-%d",
        validators=[Optional()],
    )
    gender = SelectField("Gender (Optional)", choices=GENDER_CHOICES, validators=[Optional()])
    national_id_or_ref = StringField(
        "Identification / Reference Number (Optional)",
        validators=[Optional(), Length(max=80)],
    )
    contact_info = StringField(
        "Contact Information (Optional)",
        validators=[Optional(), Length(max=150)],
    )
    address = TextAreaField("Address (Optional)", validators=[Optional(), Length(max=500)])
    status = SelectField(
        "Suspect Status",
        choices=SUSPECT_STATUS_CHOICES,
        default="PERSON_OF_INTEREST",
        validators=[DataRequired()],
    )
    description = TextAreaField(
        "Suspect Description",
        validators=[DataRequired(message="Suspect description is required."), Length(min=3)],
    )
    notes = TextAreaField("Additional Notes (Optional)", validators=[Optional()])
    submit = SubmitField("Register Suspect")


class EditSuspectForm(FlaskForm):
    """Form for editing suspect details (case association remains locked)."""

    full_name = StringField(
        "Suspect Full Name",
        validators=[DataRequired(message="Suspect name is required."), Length(min=2, max=120)],
    )
    alias = StringField("Alias (Optional)", validators=[Optional(), Length(max=100)])
    date_of_birth = DateField(
        "Date of Birth (Optional)",
        format="%Y-%m-%d",
        validators=[Optional()],
    )
    gender = SelectField("Gender (Optional)", choices=GENDER_CHOICES, validators=[Optional()])
    national_id_or_ref = StringField(
        "Identification / Reference Number (Optional)",
        validators=[Optional(), Length(max=80)],
    )
    contact_info = StringField(
        "Contact Information (Optional)",
        validators=[Optional(), Length(max=150)],
    )
    address = TextAreaField("Address (Optional)", validators=[Optional(), Length(max=500)])
    status = SelectField(
        "Suspect Status",
        choices=SUSPECT_STATUS_CHOICES,
        validators=[DataRequired()],
    )
    description = TextAreaField(
        "Suspect Description",
        validators=[DataRequired(message="Suspect description is required."), Length(min=3)],
    )
    notes = TextAreaField("Additional Notes (Optional)", validators=[Optional()])
    is_archived = BooleanField("Archive Suspect Record")
    submit = SubmitField("Save Suspect Changes")
