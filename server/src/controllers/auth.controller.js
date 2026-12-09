import jwt from 'jsonwebtoken';
import { User } from '../models/user.model.js';
import { apiError } from '../utils/apiError.js';
import { apiResponse } from '../utils/apiResponse.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendVerificationEmail, sendPasswordResetEmail } from '../utils/sendEmail.js';

const EMAIL_PATTERN = /^\S+@\S+\.\S+$/;

const getAccessTokenSecret = () =>
  process.env.ACCESS_TOKEN_SECRET ||
  process.env.JWT_ACCESS_SECRET ||
  process.env.JWT_SECRET ||
  'default_access_secret';

const getRefreshTokenSecret = () =>
  process.env.REFRESH_TOKEN_SECRET ||
  process.env.JWT_REFRESH_SECRET ||
  (process.env.JWT_SECRET ? `${process.env.JWT_SECRET}_refresh` : 'default_refresh_secret');

const setAuthCookies = (res, accessToken, refreshToken) => {
  const isProduction = process.env.NODE_ENV === 'production';
  const cookieOptions = {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? 'none' : 'lax',
    path: '/',
  };

  if (accessToken) {
    res.cookie('accessToken', accessToken, {
      ...cookieOptions,
      maxAge: 15 * 60 * 1000,
    });
  }

  if (refreshToken) {
    res.cookie('refreshToken', refreshToken, {
      ...cookieOptions,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
  }
};

const clearAuthCookies = (res) => {
  const isProduction = process.env.NODE_ENV === 'production';
  const cookieOptions = {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? 'none' : 'lax',
    path: '/',
  };

  res.clearCookie('accessToken', cookieOptions);
  res.clearCookie('refreshToken', cookieOptions);
  res.clearCookie('token', cookieOptions);
};

const sanitizeUser = (user) => {
  if (!user) return null;
  const userObject = typeof user.toObject === 'function' ? user.toObject() : { ...user };
  delete userObject.password;
  delete userObject.refreshToken;
  return userObject;
};

const publicAuthPayload = (user, accessToken, refreshToken) => ({
  accessToken,
  refreshToken,
  user: sanitizeUser(user),
});

const getClientBaseUrl = () => process.env.CLIENT_URL || 'http://localhost:5173';

const normalizeEmail = (email) => String(email || '').trim().toLowerCase();

const generateAccessAndRefreshTokens = async (userId) => {
  const user = await User.findById(userId);
  if (!user) {
    throw new apiError(404, 'User not found');
  }

  const accessToken = user.generateAccessToken();
  const refreshToken = user.generateRefreshToken();

  user.refreshToken = refreshToken;
  await user.save({ validateBeforeSave: false });

  return { accessToken, refreshToken, user };
};

export const signup = asyncHandler(async (req, res) => {
  const { name, email, password } = req.body || {};

  if (!name?.trim() || !email?.trim() || !password) {
    throw new apiError(400, 'Name, email, and password are required');
  }

  if (!EMAIL_PATTERN.test(email)) {
    throw new apiError(400, 'Please enter a valid email address');
  }

  if (password.length < 8) {
    throw new apiError(400, 'Password must be at least 8 characters long');
  }

  const normalizedEmail = normalizeEmail(email);
  const existingUser = await User.findOne({ email: normalizedEmail });

  if (existingUser) {
    if (existingUser.isVerified) {
      throw new apiError(409, 'User already exists, please login');
    }
    // Delete unverified user to allow re-signup with fresh credentials & email verification link
    await User.findByIdAndDelete(existingUser._id);
  }

  const verificationExpiry = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

  // Password will be hashed automatically by userSchema.pre('save')
  const newUser = await User.create({
    name: name.trim(),
    email: normalizedEmail,
    password,
    isVerified: false,
    emailVerificationExpiry: verificationExpiry,
  });

  const verificationToken = newUser.generateVerificationToken();
  newUser.emailVerificationToken = verificationToken;
  await newUser.save({ validateBeforeSave: false });

  try {
    await sendVerificationEmail(newUser.email, verificationToken);
    return res.status(201).json({
      success: true,
      message: 'Signup successful! Please check your email to verify your account and complete registration.',
    });
  } catch (emailError) {
    await User.findByIdAndDelete(newUser._id);
    throw new apiError(500, `Failed to send verification email via Brevo: ${emailError.message}`);
  }
});

export const verifyEmail = asyncHandler(async (req, res) => {
  const token = req.params?.token || req.query?.token;
  if (!token) {
    throw new apiError(400, 'Verification token is required');
  }

  let decoded;
  try {
    const decodedToken = decodeURIComponent(token);
    decoded = jwt.verify(decodedToken, getAccessTokenSecret());
  } catch {
    throw new apiError(400, 'Verification link is invalid or has expired');
  }

  const user = await User.findById(decoded.userId);
  if (!user) {
    throw new apiError(404, 'User not found or registration expired');
  }

  const wasVerified = user.isVerified;
  user.isVerified = true;
  user.emailVerificationToken = null;
  user.emailVerificationExpiry = null;
  await user.save({ validateBeforeSave: false });

  const { accessToken, refreshToken } = await generateAccessAndRefreshTokens(user._id);

  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json({
    success: true,
    accessToken,
    refreshToken,
    result: publicAuthPayload(user, accessToken, refreshToken),
    message: wasVerified
      ? 'Email is already verified. You can now login.'
      : 'Email verified successfully! Registration is now complete.',
  });
});

export const login = asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};

  if (!email?.trim() || !password) {
    throw new apiError(400, 'Email and password are required');
  }

  if (!EMAIL_PATTERN.test(email)) {
    throw new apiError(400, 'Please enter a valid email address');
  }

  const cleanEmail = normalizeEmail(email);
  let user = await User.findOne({ email: cleanEmail });

  if (!user) {
    user = await User.findOne({
      email: new RegExp(`^${cleanEmail.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&')}$`, 'i'),
    });
  }

  if (!user) {
    throw new apiError(404, 'User not found, Please register and try login again');
  }

  if (!user.isVerified) {
    throw new apiError(403, 'Please verify your email before logging in. Check your inbox for the verification link.');
  }

  const isPasswordCorrect = await user.isPasswordCorrect(password);
  if (!isPasswordCorrect) {
    throw new apiError(400, 'Invalid credentials');
  }

  const { accessToken, refreshToken } = await generateAccessAndRefreshTokens(user._id);

  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json({
    success: true,
    accessToken,
    refreshToken,
    result: publicAuthPayload(user, accessToken, refreshToken),
    message: 'Logged in successfully',
  });
});

export const refresh = asyncHandler(async (req, res) => {
  const incomingRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

  if (!incomingRefreshToken) {
    clearAuthCookies(res);
    throw new apiError(401, 'Refresh token is required');
  }

  let decoded;
  try {
    decoded = jwt.verify(incomingRefreshToken, getRefreshTokenSecret());
  } catch {
    clearAuthCookies(res);
    throw new apiError(403, 'Invalid or expired refresh token');
  }

  const user = await User.findById(decoded.userId || decoded._id);
  if (!user || user.refreshToken !== incomingRefreshToken) {
    clearAuthCookies(res);
    throw new apiError(403, 'Refresh token has been revoked or is invalid');
  }

  const { accessToken, refreshToken } = await generateAccessAndRefreshTokens(user._id);

  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json({
    success: true,
    accessToken,
    refreshToken,
    message: 'Token refreshed successfully',
  });
});

export const logout = asyncHandler(async (req, res) => {
  const incomingRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
  const userId = req.user?.userId || req.user?._id;

  if (userId) {
    await User.findByIdAndUpdate(userId, { refreshToken: null });
  } else if (incomingRefreshToken) {
    await User.findOneAndUpdate({ refreshToken: incomingRefreshToken }, { refreshToken: null });
  }

  clearAuthCookies(res);
  return res.status(200).json(new apiResponse(200, {}, 'Logged out successfully'));
});

export const me = asyncHandler(async (req, res) => {
  const userId = req.user?.userId || req.user?._id;
  const user = await User.findById(userId).select('-password -refreshToken');

  if (!user) {
    throw new apiError(401, 'User session is no longer valid');
  }

  return res.status(200).json({
    success: true,
    user: sanitizeUser(user),
  });
});

export const forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body || {};

  if (!email?.trim() || !EMAIL_PATTERN.test(email)) {
    throw new apiError(400, 'Please enter a valid email address');
  }

  const cleanEmail = normalizeEmail(email);
  let user = await User.findOne({ email: cleanEmail });

  if (!user) {
    user = await User.findOne({
      email: new RegExp(`^${cleanEmail.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&')}$`, 'i'),
    });
  }

  if (!user) {
    return res.status(200).json({
      success: true,
      message: 'If an account exists with that email, a password reset link has been sent.',
    });
  }

  const resetToken = user.generateResetPasswordToken();

  try {
    await sendPasswordResetEmail(user.email, resetToken);
    return res.status(200).json({
      success: true,
      message: 'Password reset link sent to your email. Please check your inbox.',
    });
  } catch (emailError) {
    throw new apiError(500, `Failed to send password reset email via Brevo: ${emailError.message}`);
  }
});

export const resetPassword = asyncHandler(async (req, res) => {
  const { token, newPassword } = req.body || {};

  if (!token || !newPassword) {
    throw new apiError(400, 'Token and new password are required');
  }

  if (newPassword.length < 8) {
    throw new apiError(400, 'Password must be at least 8 characters long');
  }

  let decoded;
  try {
    const decodedToken = decodeURIComponent(token);
    decoded = jwt.verify(decodedToken, getAccessTokenSecret());
  } catch {
    throw new apiError(400, 'Reset token is invalid or has expired');
  }

  const user = await User.findById(decoded.userId || decoded._id);
  if (!user) {
    throw new apiError(404, 'User not found');
  }

  user.password = newPassword;
  user.refreshToken = null;
  await user.save();

  clearAuthCookies(res);

  return res.status(200).json({
    success: true,
    message: 'Password reset successfully. Please log in with your new password.',
  });
});

export const updateProfile = asyncHandler(async (req, res) => {
  const { name } = req.body || {};

  if (!name?.trim()) {
    throw new apiError(400, 'Name is required');
  }

  const userId = req.user?.userId || req.user?._id;
  const user = await User.findById(userId);

  if (!user) {
    throw new apiError(404, 'User not found');
  }

  user.name = name.trim();
  await user.save();

  return res.status(200).json({
    success: true,
    message: 'Profile updated successfully',
    user: sanitizeUser(user),
  });
});

export const changePassword = asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};

  if (!currentPassword || !newPassword) {
    throw new apiError(400, 'Current password and new password are required');
  }

  if (newPassword.length < 8) {
    throw new apiError(400, 'New password must be at least 8 characters long');
  }

  const userId = req.user?.userId || req.user?._id;
  const user = await User.findById(userId);

  if (!user) {
    throw new apiError(404, 'User not found');
  }

  const isMatch = await user.isPasswordCorrect(currentPassword);
  if (!isMatch) {
    throw new apiError(400, 'Incorrect current password');
  }

  user.password = newPassword;
  await user.save();

  return res.status(200).json({
    success: true,
    message: 'Password changed successfully',
  });
});
