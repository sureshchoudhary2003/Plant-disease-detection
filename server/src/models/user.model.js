import mongoose, { Schema } from 'mongoose';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

const getAccessTokenSecret = () =>
  process.env.ACCESS_TOKEN_SECRET ||
  process.env.JWT_ACCESS_SECRET ||
  process.env.JWT_SECRET ||
  'default_access_secret';

const getRefreshTokenSecret = () =>
  process.env.REFRESH_TOKEN_SECRET ||
  process.env.JWT_REFRESH_SECRET ||
  (process.env.JWT_SECRET ? `${process.env.JWT_SECRET}_refresh` : 'default_refresh_secret');

const userSchema = new Schema(
  {
    name: {
      type: String,
      required: [true, 'Name is required'],
      trim: true,
    },
    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    password: {
      type: String,
      required: [true, 'Password is required'],
      minlength: [8, 'Password must be at least 8 characters long'],
    },
    isVerified: {
      type: Boolean,
      default: false,
    },
    emailVerificationToken: {
      type: String,
      default: null,
    },
    emailVerificationExpiry: {
      type: Date,
      default: null,
    },
    refreshToken: {
      type: String,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

userSchema.virtual('isEmailVerified').get(function () {
  return this.isVerified;
});

userSchema.pre('save', async function (next) {
  if (!this.isModified('password')) {
    return typeof next === 'function' ? next() : undefined;
  }

  this.password = await bcrypt.hash(this.password, 10);
  if (typeof next === 'function') next();
});

userSchema.methods.isPasswordCorrect = async function (password) {
  return await bcrypt.compare(password, this.password);
};

userSchema.methods.generateAccessToken = function () {
  return jwt.sign(
    {
      _id: this._id,
      userId: this._id,
      email: this.email,
      name: this.name,
    },
    getAccessTokenSecret(),
    {
      expiresIn: process.env.ACCESS_TOKEN_EXPIRY || '15m',
    }
  );
};

userSchema.methods.generateRefreshToken = function () {
  return jwt.sign(
    {
      _id: this._id,
      userId: this._id,
    },
    getRefreshTokenSecret(),
    {
      expiresIn: process.env.REFRESH_TOKEN_EXPIRY || '7d',
    }
  );
};

userSchema.methods.generateVerificationToken = function () {
  return jwt.sign(
    {
      userId: this._id,
      type: 'verify',
    },
    getAccessTokenSecret(),
    {
      expiresIn: '1h',
    }
  );
};

userSchema.methods.generateResetPasswordToken = function () {
  return jwt.sign(
    {
      userId: this._id,
      type: 'reset',
    },
    getAccessTokenSecret(),
    {
      expiresIn: '1h',
    }
  );
};

export const User = mongoose.model('User', userSchema);
export default User;
