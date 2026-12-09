import dotenv from 'dotenv';
import connectDB from './db/index.js';
import { app } from './app.js';

dotenv.config({
  path: './.env',
});

connectDB()
  .then(() => {
    const port = process.env.PORT || 5001;
    const server = app.listen(port, () => {
      console.log(`\n⚙️ Server is running at port : ${port}`);
    });

    server.on('error', (error) => {
      console.error('Express server error:', error);
    });
  })
  .catch((err) => {
    console.error('MongoDB connection failed !!', err);
    process.exit(1);
  });
