"""WTForms for filtered PDF and CSV report generation."""

from flask_wtf import FlaskForm
from wtforms import DateField, SelectField, StringField, SubmitField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, Optional

from app.models.case import CASE_STATUS_LABELS, VALID_CASE_STATUSES
from app.models.evidence import (
    CUSTODY_STATUS_LABELS,
    EVIDENCE_TYPE_LABELS,
    VALID_CUSTODY_STATUSES,
    VALID_EVIDENCE_TYPES,
)
from app.security.permissions import VALID_REPORT_TYPES
from app.services.report_service import REPORT_TYPE_LABELS


def _coerce_int_or_zero(val) -> int:
    if val in (None, ""):
        return 0
    return int(val)


def _coerce_str_or_empty(val) -> str:
    if val is None:
        return ""
    return str(val)


ALL_REPORT_TYPE_CHOICES = [
    SelectChoice(rt, REPORT_TYPE_LABELS[rt]) for rt in VALID_REPORT_TYPES
]

EXPORT_FORMAT_CHOICES = [
    SelectChoice("pdf", "PDF Document (.pdf)"),
    SelectChoice("csv", "CSV Spreadsheet (.csv)"),
]

CASE_STATUS_FILTER_CHOICES = [SelectChoice("", "All Case Statuses")] + [
    SelectChoice(s, CASE_STATUS_LABELS[s]) for s in VALID_CASE_STATUSES
]

EVIDENCE_TYPE_FILTER_CHOICES = [SelectChoice("", "All Evidence Types")] + [
    SelectChoice(t, EVIDENCE_TYPE_LABELS[t]) for t in VALID_EVIDENCE_TYPES
]

CUSTODY_STATUS_FILTER_CHOICES = [SelectChoice("", "All Custody Statuses")] + [
    SelectChoice(cs, CUSTODY_STATUS_LABELS[cs]) for cs in VALID_CUSTODY_STATUSES
]


class ReportExportForm(FlaskForm):
    """CSRF-protected report generation and filter form."""

    report_type = SelectField(
        "Report Type",
        choices=ALL_REPORT_TYPE_CHOICES,
        validators=[DataRequired(message="Report type is required.")],
    )
    export_format = SelectField(
        "Export Format",
        choices=EXPORT_FORMAT_CHOICES,
        default="pdf",
        validators=[DataRequired(message="Export format is required.")],
    )
    case_number = StringField(
        "Case Number (Optional)",
        validators=[Optional(), Length(max=50)],
    )
    case_status = SelectField(
        "Case Status",
        coerce=_coerce_str_or_empty,
        choices=CASE_STATUS_FILTER_CHOICES,
        default="",
        validators=[Optional()],
    )
    evidence_code = StringField(
        "Evidence Code (Optional)",
        validators=[Optional(), Length(max=60)],
    )
    evidence_type = SelectField(
        "Evidence Type",
        coerce=_coerce_str_or_empty,
        choices=EVIDENCE_TYPE_FILTER_CHOICES,
        default="",
        validators=[Optional()],
    )
    custody_status = SelectField(
        "Custody Status",
        coerce=_coerce_str_or_empty,
        choices=CUSTODY_STATUS_FILTER_CHOICES,
        default="",
        validators=[Optional()],
    )
    investigator_id = SelectField(
        "Assigned Investigator",
        coerce=_coerce_int_or_zero,
        choices=[SelectChoice(0, "All Investigators")],
        default=0,
    )
    date_from = DateField(
        "From Date (Optional)",
        format="%Y-%m-%d",
        validators=[Optional()],
    )
    date_to = DateField(
        "To Date (Optional)",
        format="%Y-%m-%d",
        validators=[Optional()],
    )
    submit = SubmitField("Generate & Download Report")
