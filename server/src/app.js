import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import morgan from 'morgan';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import authRouter from './routes/auth.routes.js';
import diagnosisRouter from './routes/diagnosis.routes.js';
import predictRouter from './routes/predict.routes.js';
import chatRouter from './routes/chat.routes.js';
import { apiError } from './utils/apiError.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

app.set('trust proxy', 1);

// Rate limiter configuration
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: process.env.NODE_ENV === 'production' ? 100 : 10000,
    standardHeaders: true,
    legacyHeaders: false,
  })
);

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);

app.use(morgan('combined'));
app.use(express.json({ limit: '16kb' }));
app.use(express.urlencoded({ extended: true, limit: '16kb' }));
app.use(cookieParser());

const allowedOrigins = [
  process.env.CLIENT_URL,
  'http://localhost:5173',
  'http://localhost:5174',
  'http://localhost:3000',
].filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      // Allow requests with no origin (like mobile apps, curl, or Postman)
      if (!origin) return callback(null, true);
      if (allowedOrigins.includes(origin) || process.env.NODE_ENV !== 'production') {
        return callback(null, true);
      }
      return callback(null, true);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Cookie', 'x-request-source'],
    exposedHeaders: ['Set-Cookie', 'x-access-token'],
  })
);

// Static uploads directory
app.use(
  '/uploads',
  (req, res, next) => {
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    next();
  },
  express.static(path.join(__dirname, '../uploads'))
);

// Root health check endpoint
app.get('/', (req, res) => {
  res.status(200).json({
    message: 'Plant Disease Detection API is running',
    status: 'ok',
    timestamp: new Date().toISOString(),
    path: '/',
    success: true,
    errors: [],
  });
});

// Route declarations
app.use('/api/auth', authRouter);
app.use('/api/diagnosis', diagnosisRouter);
app.use('/api/predict', predictRouter);
app.use('/api/chat', chatRouter);

// Global Error Handler
app.use((err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  if (err instanceof apiError) {
    return res.status(err.statusCode).json({
      success: false,
      message: err.message,
      errors: err.errors,
      code: err.code || (err.statusCode === 503 ? 'MODEL_OFFLINE' : undefined),
      isOffline: err.isOffline || err.statusCode === 503 || err.code === 'MODEL_OFFLINE',
    });
  }

  if (err?.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({
      success: false,
      message: 'File too large. Maximum upload size is 5MB.',
    });
  }

  if (err?.message === 'Only image files are allowed') {
    return res.status(400).json({
      success: false,
      message: err.message,
    });
  }

  if (err instanceof SyntaxError && 'body' in err) {
    return res.status(400).json({
      success: false,
      message: 'Invalid JSON request body',
    });
  }

  console.error('[GLOBAL ERROR HANDLER]:', err);
  return res.status(500).json({
    success: false,
    message: 'Internal Server Error',
    error: process.env.NODE_ENV === 'production' ? undefined : err.message,
  });
});

export { app };
export default app;
