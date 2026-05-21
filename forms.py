from flask_wtf import FlaskForm

from wtforms import StringField, PasswordField, SubmitField, FileField

from wtforms.validators import DataRequired, Email

class RegisterForm(FlaskForm):

    username = StringField(
        'Username',
        validators=[DataRequired()]
    )

    email = StringField(
        'Email',
        validators=[DataRequired(), Email()]
    )

    password = PasswordField(
        'Password',
        validators=[DataRequired()]
    )

    submit = SubmitField('Register')


class LoginForm(FlaskForm):

    username = StringField(
        'Username',
        validators=[DataRequired()]
    )

    password = PasswordField(
        'Password',
        validators=[DataRequired()]
    )

    submit = SubmitField('Login')


class UploadForm(FlaskForm):

    file = FileField(
        'Select File',
        validators=[DataRequired()]
    )

    password = PasswordField(
        'Encryption Password',
        validators=[DataRequired()]
    )

    submit = SubmitField('Upload Securely')
