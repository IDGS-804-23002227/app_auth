from flask import Flask, Blueprint, render_template, redirect, url_for, request, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required
from flask_security.utils import login_user, logout_user
from .models import User
from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')

@auth.route('/login')
def login():
    return render_template('/security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False
    
    #Consultamos un usuario con el email
    user = User.query.filter_by(email=email).first()
    
    #Vconsultamos i el usuario existe y su contraseña
    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning(f'acceso fallido: {email}')
        flash('El email y contraseña son incorrectas')
        return redirect(url_for('auth.login'))
    
    #Crear una sesion y logueamos al usuario
    login_user(user, remember=remember)
    current_app.logger.debug(f'Acceso exitoso: ID {user.id} - {user.email}')
    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('/security/register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')
    
    user = User.query.filter_by(email=email).first()
    
    if user:
        flash('ya existe correo')
        return redirect(url_for('auth.register'))
    
    #Crear un nuevo usuario
    user_datastore.create_user(name=name, email=email, password=generate_password_hash(password, method='pbkdf2:sha256'))
    db.session.commit()
    
    current_app.logger.debug(f'Registro exitoso: {email}')
    return redirect(url_for('auth.login'))

@auth.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('main.index'))