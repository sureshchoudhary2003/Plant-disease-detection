import mongoose, { Schema } from 'mongoose';

const diagnosisSchema = new Schema(
  {
    user: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    imageUrl: {
      type: String,
      required: true,
    },
    cloudinaryUrl: {
      type: String,
      required: true,
    },
    diseaseName: {
      type: String,
      required: true,
      trim: true,
    },
    confidence: {
      type: Number,
      required: true,
    },
  },
  {
    timestamps: true,
  }
);

export const Diagnosis = mongoose.model('Diagnosis', diagnosisSchema);
export default Diagnosis;
