"""WTForms for explicit CSRF-protected Chain-of-Custody operations."""

from flask_wtf import FlaskForm
from wtforms import HiddenField, SelectField, StringField, SubmitField, TextAreaField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Optional


def _coerce_int_or_zero(val) -> int:
    if val in (None, ""):
        return 0
    return int(val)


class ReceiveEvidenceForm(FlaskForm):
    """Evidence Room Staff receipt confirmation form."""

    submission_token = HiddenField()
    from_location = StringField(
        "Received From Location",
        default="Police Station Intake",
        validators=[Optional(), Length(max=255)],
    )
    to_location = StringField(
        "Receiving Vault / Desk",
        default="Evidence Room Intake",
        validators=[DataRequired(message="Receiving location is required."), Length(max=255)],
    )
    notes = TextAreaField(
        "Receipt Notes",
        validators=[DataRequired(message="Receipt notes are required."), Length(min=3)],
    )
    submit = SubmitField("Confirm Evidence Receipt")


class StoreEvidenceForm(FlaskForm):
    """Evidence Room Staff storage and locker assignment form."""

    submission_token = HiddenField()
    storage_location = StringField(
        "Storage Location / Vault Room",
        validators=[DataRequired(message="Storage location is required."), Length(min=2, max=255)],
    )
    locker_reference = StringField(
        "Locker / Bin Reference",
        validators=[DataRequired(message="Locker reference is required."), Length(min=2, max=100)],
    )
    notes = TextAreaField(
        "Storage Notes",
        validators=[DataRequired(message="Storage notes are required."), Length(min=3)],
    )
    submit = SubmitField("Record Storage Assignment")


class TransferEvidenceForm(FlaskForm):
    """Evidence Room Staff custody transfer form."""

    submission_token = HiddenField()
    to_user_id = SelectField(
        "Authorized Receiving User",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- Select Recipient --")],
        validators=[DataRequired(message="A receiving user must be selected.")],
    )
    from_location = StringField(
        "Origin Location",
        validators=[Optional(), Length(max=255)],
    )
    to_location = StringField(
        "Destination Location",
        validators=[DataRequired(message="Destination location is required."), Length(min=2, max=255)],
    )
    notes = TextAreaField(
        "Transfer Purpose / Remarks",
        validators=[DataRequired(message="Transfer remarks are required."), Length(min=3)],
    )
    submit = SubmitField("Confirm Custody Transfer")


class RetrieveEvidenceForm(FlaskForm):
    """Explicit custody retrieval form (Investigator or Evidence Room Staff)."""

    submission_token = HiddenField()
    recipient_id = SelectField(
        "Retrieving Recipient",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- Self --")],
    )
    to_location = StringField(
        "Destination / Analysis Location",
        default="Investigation Workspace",
        validators=[DataRequired(message="Destination location is required."), Length(min=2, max=255)],
    )
    purpose = TextAreaField(
        "Purpose of Retrieval",
        validators=[DataRequired(message="Purpose of retrieval is required."), Length(min=3)],
    )
    submit = SubmitField("Record Custody Retrieval")


class ReturnEvidenceForm(FlaskForm):
    """Evidence return form."""

    submission_token = HiddenField()
    receiving_user_id = SelectField(
        "Receiving Evidence Room Custodian",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "-- Select Evidence Room Staff --")],
    )
    to_location = StringField(
        "Return Location",
        default="Evidence Room Intake",
        validators=[DataRequired(message="Return location is required."), Length(min=2, max=255)],
    )
    notes = TextAreaField(
        "Return Condition / Notes",
        validators=[DataRequired(message="Return notes are required."), Length(min=3)],
    )
    submit = SubmitField("Record Evidence Return")
