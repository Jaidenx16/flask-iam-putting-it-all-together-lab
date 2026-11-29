#!/usr/bin/env python3

from flask import request, session
from flask_restful import Resource
from sqlalchemy.exc import IntegrityError

from config import app, db, api
from models import User, Recipe, UserSchema, RecipeSchema

class Signup(Resource):
    def post(self):
        data = request.get_json(silent=True) or {}
        try:
            user = User(username=data.get('username'), image_url=data.get('image_url'), bio=data.get('bio'))
            if not data.get('password'):
                raise ValueError('Password must be present')
            user.password_hash = data['password']
            db.session.add(user)
            db.session.commit()
        except ValueError as error:
            db.session.rollback()
            return {'errors': [str(error)]}, 422
        except IntegrityError:
            db.session.rollback()
            return {'errors': ['Username is already taken']}, 422

        session['user_id'] = user.id
        return UserSchema().dump(user), 201

class CheckSession(Resource):
    def get(self):
        user_id = session.get('user_id')
        user = db.session.get(User, user_id) if user_id else None
        if user is None:
            return {'errors': ['Not authorized']}, 401
        return UserSchema().dump(user), 200

class Login(Resource):
    def post(self):
        data = request.get_json(silent=True) or {}
        user = User.query.filter_by(username=data.get('username')).first()
        password = data.get('password')
        if user is None or not user._password_hash or not isinstance(password, str) or not user.authenticate(password):
            return {'errors': ['Invalid username or password']}, 401
        session['user_id'] = user.id
        return UserSchema().dump(user), 200

class Logout(Resource):
    def delete(self):
        if not session.get('user_id'):
            return {'errors': ['Not authorized']}, 401
        session.pop('user_id', None)
        return '', 204

class RecipeIndex(Resource):
    def get(self):
        user_id = session.get('user_id')
        if not user_id or db.session.get(User, user_id) is None:
            return {'errors': ['Not authorized']}, 401
        return RecipeSchema(many=True).dump(Recipe.query.all()), 200

    def post(self):
        user_id = session.get('user_id')
        user = db.session.get(User, user_id) if user_id else None
        if user is None:
            return {'errors': ['Not authorized']}, 401

        data = request.get_json(silent=True) or {}
        try:
            minutes = data.get('minutes_to_complete')
            recipe = Recipe(
                title=data.get('title'),
                instructions=data.get('instructions'),
                minutes_to_complete=int(minutes) if minutes is not None else None,
                user=user,
            )
            db.session.add(recipe)
            db.session.commit()
        except (ValueError, TypeError) as error:
            db.session.rollback()
            return {'errors': [str(error)]}, 422
        except IntegrityError:
            db.session.rollback()
            return {'errors': ['Recipe is invalid']}, 422
        return RecipeSchema().dump(recipe), 201

api.add_resource(Signup, '/signup', endpoint='signup')
api.add_resource(CheckSession, '/check_session', endpoint='check_session')
api.add_resource(Login, '/login', endpoint='login')
api.add_resource(Logout, '/logout', endpoint='logout')
api.add_resource(RecipeIndex, '/recipes', endpoint='recipes')


if __name__ == '__main__':
    app.run(port=5555, debug=True)
