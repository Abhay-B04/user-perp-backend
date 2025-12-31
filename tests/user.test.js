const request = require('supertest');
const app = require('../server');
const User = require('../models/User');
const mongoose = require('mongoose');

beforeAll(async () => {
  await mongoose.connect('mongodb://localhost:27017/test');
});

afterAll(async () => {
  await mongoose.connection.db.dropDatabase();
  await mongoose.connection.close();
});

describe('User API', () => {
  test('POST /api/auth/signup - creates user', async () => {
    const res = await request(app)
      .post('/api/auth/signup')
      .send({ fullName: 'Test User', email: 'test@example.com', password: 'password123' });
    expect(res.status).toBe(201);
    expect(res.body.user.email).toBe('test@example.com');
  });

  test('POST /api/auth/login - valid credentials', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'test@example.com', password: 'password123' });
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('token');
  });

  test('POST /api/auth/signup - duplicate email', async () => {
    const res = await request(app)
      .post('/api/auth/signup')
      .send({ fullName: 'Duplicate', email: 'test@example.com', password: 'password123' });
    expect(res.status).toBe(409);
  });

  test('POST /api/auth/login - invalid password', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'test@example.com', password: 'wrong' });
    expect(res.status).toBe(401);
  });

  test('Password hashing works', async () => {
    const user = new User({ fullName: 'Hash Test', email: 'hash@test.com', password: 'test123' });
    await user.save();
    const foundUser = await User.findById(user._id).select('+password');
    expect(await bcrypt.compare('test123', foundUser.password)).toBe(true);
  });
});
