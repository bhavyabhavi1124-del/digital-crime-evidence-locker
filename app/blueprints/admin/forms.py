"""WTForms for System Administrator user management."""

from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, SelectField, StringField, SubmitField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp

from app.models.user import ROLE_LABELS, VALID_ROLES


ROLE_CHOICES = [SelectChoice(role, ROLE_LABELS[role]) for role in VALID_ROLES]


class CreateUserForm(FlaskForm):
    """Form for creating a new staff user account."""

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=64, message="Username must be between 3 and 64 characters."),
            Regexp(
                r"^[A-Za-z0-9_.-]+$",
                message="Username may contain only letters, numbers, dots, underscores, or hyphens.",
            ),
        ],
    )
    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
            Length(max=120),
        ],
    )
    badge_or_staff_id = StringField(
        "Badge / Staff ID",
        validators=[
            DataRequired(message="Badge or Staff ID is required."),
            Length(min=2, max=50),
        ],
    )
    role = SelectField(
        "Assigned Role",
        choices=ROLE_CHOICES,
        validators=[DataRequired(message="Role is required.")],
    )
    password = PasswordField(
        "Initial Password",
        validators=[
            DataRequired(message="Initial password is required."),
            Length(min=10, message="Password must be at least 10 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm the password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    is_active = BooleanField("Account Active", default=True)
    submit = SubmitField("Create User")


class EditUserForm(FlaskForm):
    """Form for updating user metadata, role, and active state."""

    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Enter a valid email address."),
            Length(max=120),
        ],
    )
    badge_or_staff_id = StringField(
        "Badge / Staff ID",
        validators=[
            DataRequired(message="Badge or Staff ID is required."),
            Length(min=2, max=50),
        ],
    )
    role = SelectField(
        "Assigned Role",
        choices=ROLE_CHOICES,
        validators=[DataRequired(message="Role is required.")],
    )
    is_active = BooleanField("Account Active")
    submit = SubmitField("Save Changes")


class ResetPasswordForm(FlaskForm):
    """Form for administrator-initiated password reset."""

    new_password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=10, message="Password must be at least 10 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm the new password."),
            EqualTo("new_password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Reset Password")
