import jwt from 'jsonwebtoken';
import { User } from '../models/user.model.js';
import { apiError } from '../utils/apiError.js';
import { asyncHandler } from '../utils/asyncHandler.js';

const getAccessTokenSecret = () =>
  process.env.ACCESS_TOKEN_SECRET ||
  process.env.JWT_ACCESS_SECRET ||
  process.env.JWT_SECRET ||
  'default_access_secret';

const getRefreshTokenSecret = () =>
  process.env.REFRESH_TOKEN_SECRET ||
  process.env.JWT_REFRESH_SECRET ||
  (process.env.JWT_SECRET ? `${process.env.JWT_SECRET}_refresh` : 'default_refresh_secret');

const getTokenFromRequest = (req) => {
  const accessTokenCookie = req.cookies?.accessToken;
  if (accessTokenCookie) return accessTokenCookie;

  const authHeader = req.headers?.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }

  const legacyCookie = req.cookies?.token;
  if (legacyCookie) return legacyCookie;

  return null;
};

export const verifyJWT = asyncHandler(async (req, res, next) => {
  const token = getTokenFromRequest(req);
  const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

  if (token) {
    try {
      const decoded = jwt.verify(token, getAccessTokenSecret());
      const userId = decoded?.userId || decoded?._id;
      const user = await User.findById(userId).select('-password');

      if (user) {
        req.user = user;
        return next();
      }
    } catch {
      // Access token expired or invalid, proceed to refresh token auto-healing
    }
  }

  // Attempt auto-healing using refresh token if available
  if (refreshToken) {
    try {
      const decodedRefresh = jwt.verify(refreshToken, getRefreshTokenSecret());
      const userId = decodedRefresh?.userId || decodedRefresh?._id;
      const user = await User.findById(userId);

      if (user && user.refreshToken === refreshToken) {
        const newAccessToken = user.generateAccessToken();
        const isProduction = process.env.NODE_ENV === 'production';

        res.cookie('accessToken', newAccessToken, {
          httpOnly: true,
          secure: isProduction,
          sameSite: isProduction ? 'none' : 'lax',
          path: '/',
          maxAge: 15 * 60 * 1000,
        });

        res.setHeader('x-access-token', newAccessToken);

        req.user = user;
        return next();
      }
    } catch (refreshErr) {
      console.warn('Auto-healing refresh token failed:', refreshErr.message);
    }
  }

  res.set('Cache-Control', 'no-store');
  const error = new apiError(401, 'Session expired. Please login again');
  error.code = 'TOKEN_EXPIRED';
  throw error;
});

export const optionalAuth = asyncHandler(async (req, res, next) => {
  const token = getTokenFromRequest(req);
  const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

  if (token) {
    try {
      const decoded = jwt.verify(token, getAccessTokenSecret());
      const userId = decoded?.userId || decoded?._id;
      const user = await User.findById(userId).select('-password');

      if (user) {
        req.user = user;
        return next();
      }
    } catch {
      // Ignore token failure for optional auth
    }
  }

  if (refreshToken) {
    try {
      const decodedRefresh = jwt.verify(refreshToken, getRefreshTokenSecret());
      const userId = decodedRefresh?.userId || decodedRefresh?._id;
      const user = await User.findById(userId);

      if (user && user.refreshToken === refreshToken) {
        req.user = user;
        return next();
      }
    } catch {
      // Ignore refresh token failure for optional auth
    }
  }

  return next();
});

export const requireAuth = verifyJWT;
export default verifyJWT;
