import { Router } from 'express';
import {
  signup,
  verifyEmail,
  login,
  refresh,
  logout,
  me,
  forgotPassword,
  resetPassword,
  updateProfile,
  changePassword,
} from '../controllers/auth.controller.js';
import { verifyJWT } from '../middlewares/auth.middleware.js';

const router = Router();

router.route('/signup').post(signup);
router.route('/verify/:token').get(verifyEmail);
router.route('/login').post(login);
router.route('/refresh').post(refresh);
router.route('/logout').post(logout);
router.route('/me').get(verifyJWT, me);

router.route('/forgot-password').post(forgotPassword);
router.route('/reset-password').post(resetPassword);
router.route('/profile').put(verifyJWT, updateProfile);
router.route('/change-password').put(verifyJWT, changePassword);

export default router;
