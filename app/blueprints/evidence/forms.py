"""WTForms for digital evidence registration and upload."""

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired
from wtforms import (
    DateTimeLocalField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Optional, Regexp

from app.models.evidence import EVIDENCE_TYPE_LABELS, VALID_EVIDENCE_TYPES


EVIDENCE_TYPE_CHOICES = [
    SelectChoice(t, EVIDENCE_TYPE_LABELS[t]) for t in VALID_EVIDENCE_TYPES
]


def _coerce_int_or_zero(val) -> int:
    if val in (None, ""):
        return 0
    return int(val)


class RegisterEvidenceForm(FlaskForm):
    """Form for Police Station Staff to register and upload digital evidence."""

    evidence_code = StringField(
        "Evidence Code",
        validators=[
            DataRequired(message="Evidence code is required."),
            Length(min=3, max=60),
            Regexp(
                r"^[A-Za-z0-9_-]+$",
                message="Evidence code may contain only letters, numbers, hyphens, and underscores.",
            ),
        ],
    )
    case_id = SelectField(
        "Associated Case",
        coerce=int,
        validators=[DataRequired(message="An associated case must be selected.")],
    )
    suspect_id = SelectField(
        "Associated Suspect (Optional)",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- None / General Case Evidence --")],
    )
    evidence_title = StringField(
        "Evidence Title",
        validators=[DataRequired(message="Evidence title is required."), Length(min=3, max=200)],
    )
    evidence_type = SelectField(
        "Evidence Type",
        choices=EVIDENCE_TYPE_CHOICES,
        validators=[DataRequired(message="Evidence type is required.")],
    )
    description = TextAreaField(
        "Evidence Description",
        validators=[DataRequired(message="Evidence description is required."), Length(min=5)],
    )
    collected_by_name = StringField(
        "Collected By (Name / Rank)",
        validators=[DataRequired(message="Collector name is required."), Length(min=2, max=120)],
    )
    collected_by_id = SelectField(
        "Collector Staff Account (Optional)",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- External / Not Listed --")],
    )
    collection_datetime = DateTimeLocalField(
        "Collection Date & Time",
        format="%Y-%m-%dT%H:%M",
        validators=[DataRequired(message="Collection date and time are required.")],
    )
    collection_location = StringField(
        "Collection Location",
        validators=[DataRequired(message="Collection location is required."), Length(min=2, max=255)],
    )
    collection_method = StringField(
        "Collection Method",
        validators=[DataRequired(message="Collection method is required."), Length(min=2, max=150)],
    )
    evidence_file = FileField(
        "Digital Evidence File",
        validators=[FileRequired(message="An evidence file must be selected for upload.")],
    )
    submit = SubmitField("Register & Upload Evidence")
