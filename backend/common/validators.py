import re

from django.core.exceptions import ValidationError

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_valid_email(value: str) -> bool:
    if not value:
        return False
    return bool(EMAIL_REGEX.match(value.strip()))


def validate_email_format(value: str):
    if not is_valid_email(value):
        raise ValidationError(f"'{value}' is not a valid email address.")


class StrongPasswordValidator:
    """
    Composition + length rules for new passwords, as a standard Django password validator.

    Used by the authenticated "change password" endpoint (accounts.serializers.ChangePasswordSerializer) on top
    of the project's AUTH_PASSWORD_VALIDATORS (similarity to user details, minimum length, common passwords,
    all-numeric). It is deliberately NOT registered in AUTH_PASSWORD_VALIDATORS so sign-up, invitation and
    reset flows behave exactly as before; add "common.validators.StrongPasswordValidator" there if you want
    the same policy everywhere.

    The frontend mirrors these rules (frontend/src/utils/passwordPolicy.js) for live feedback only; this
    class is the authority.
    """

    MAX_LENGTH = 128  # bounds the work done by the password hasher

    def validate(self, password, user=None):
        errors = []
        if len(password) > self.MAX_LENGTH:
            errors.append(f"Password must be at most {self.MAX_LENGTH} characters long.")
        if not any(ch.isupper() for ch in password):
            errors.append("Password must contain at least one uppercase letter.")
        if not any(ch.islower() for ch in password):
            errors.append("Password must contain at least one lowercase letter.")
        if not any(ch.isdigit() for ch in password):
            errors.append("Password must contain at least one number.")
        if not any(not ch.isalnum() for ch in password):
            errors.append("Password must contain at least one special character (for example ! @ # $ %).")
        if errors:
            raise ValidationError(errors, code="password_too_weak")

    def get_help_text(self):
        return (
            "Your password must include an uppercase letter, a lowercase letter, a number and a special "
            f"character, and be at most {self.MAX_LENGTH} characters long."
        )