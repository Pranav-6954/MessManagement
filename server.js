const express = require("express");
const mongoose = require("mongoose");
const bodyParser = require("body-parser");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static("public"));

mongoose
  .connect("mongodb://127.0.0.1:27017/messDB", {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  })
  .then(() => console.log("✅ MongoDB Connected"))
  .catch((err) => console.log(err));

const JWT_SECRET = "mess_secret_key";

// Schemas
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
});

const memberSchema = new mongoose.Schema({
  name: String,
  room: Number,
  mealPlan: String,
  totalPayment: { type: Number, default: 0 },
});

const employeeSchema = new mongoose.Schema({
  name: String,
  role: String,
  contact: String,
});

const foodSchema = new mongoose.Schema({
  name: String,
  price: Number,
});

const paymentSchema = new mongoose.Schema({
  memberId: mongoose.Schema.Types.ObjectId,
  amount: Number,
  date: { type: Date, default: Date.now },
});

// Models
const User = mongoose.model("User", userSchema);
const Member = mongoose.model("Member", memberSchema);
const Employee = mongoose.model("Employee", employeeSchema);
const Food = mongoose.model("Food", foodSchema);
const Payment = mongoose.model("Payment", paymentSchema);

// Middleware for JWT verification
function verifyToken(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(403).send("Access denied: No token provided");
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    res.status(401).send("Invalid token");
  }
}

// Auth Routes
app.post("/signup", async (req, res) => {
  const { name, email, password } = req.body;
  const existingUser = await User.findOne({ email });
  if (existingUser) return res.status(400).send("User already exists");
  const hashedPassword = await bcrypt.hash(password, 10);
  const newUser = new User({ name, email, password: hashedPassword });
  await newUser.save();
  res.send("Signup successful");
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(400).send("User not found");
  const validPass = await bcrypt.compare(password, user.password);
  if (!validPass) return res.status(400).send("Invalid credentials");
  const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: "1h" });
  res.json({ message: "Login successful", token });
});

// Protected APIs
app.get("/dashboard", verifyToken, async (req, res) => {
  const totalMembers = await Member.countDocuments();
  const totalEmployees = await Employee.countDocuments();
  const totalFoodItems = await Food.countDocuments();
  const totalPayments = await Payment.aggregate([
    { $group: { _id: null, total: { $sum: "$amount" } } },
  ]);
  res.json({
    totalMembers,
    totalEmployees,
    totalFoodItems,
    totalPayments: totalPayments[0] ? totalPayments[0].total : 0,
  });
});

app.post("/members", verifyToken, async (req, res) => {
  const member = new Member(req.body);
  await member.save();
  res.send("Member added");
});
app.get("/members", verifyToken, async (req, res) => res.json(await Member.find()));

app.post("/employees", verifyToken, async (req, res) => {
  const employee = new Employee(req.body);
  await employee.save();
  res.send("Employee added");
});
app.get("/employees", verifyToken, async (req, res) => res.json(await Employee.find()));

app.post("/food", verifyToken, async (req, res) => {
  const food = new Food(req.body);
  await food.save();
  res.send("Food added");
});
app.get("/food", verifyToken, async (req, res) => res.json(await Food.find()));

app.post("/payments", verifyToken, async (req, res) => {
  const payment = new Payment(req.body);
  await payment.save();
  await Member.findByIdAndUpdate(req.body.memberId, { $inc: { totalPayment: req.body.amount } });
  res.send("Payment recorded");
});
app.get("/payments", verifyToken, async (req, res) => res.json(await Payment.find()));

app.listen(3000, () => console.log("🚀 Server running at http://localhost:3000"));
