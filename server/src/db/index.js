import mongoose from 'mongoose';
import { DB_NAME } from '../constants.js';

const connectDB = async () => {
  try {
    const uri = process.env.MONGO_URI || process.env.MONGODB_URI;
    if (!uri) {
      throw new Error('MONGO_URI / MONGODB_URI environment variable is not set');
    }

    const connectionInstance = await mongoose.connect(uri, {
      dbName: DB_NAME,
    });

    console.log(`\n MongoDB connected !! DB HOST : ${connectionInstance.connection.host}`);
  } catch (error) {
    console.error('MongoDB connection error:', error);
    process.exit(1);
  }
};

export default connectDB;
