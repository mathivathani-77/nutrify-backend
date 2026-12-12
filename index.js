const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const userModel = require('./Schemas/userSchema');
const foodModel = require('./Schemas/foodSchema');
const trackModel = require('./Schemas/trackSchema');
require('dotenv').config();
const helmet = require('helmet');
const limiter = require('express-rate-limit');
const cors = require('cors');

const app = express();

// Trust Render's reverse proxy so express-rate-limit works properly
app.set('trust proxy', 1);

app.use(express.json());
app.use(helmet());
app.use(cors());

const rateLimit = limiter.rateLimit({
    windowMs: 5 * 60 * 1000,
    limit: 25,
    message: "Please try after 5 minutes"
});
app.use("/login", rateLimit);
app.use("/register", rateLimit);

// Auth Token Middleware
function middleware(req, res, next) {
    let auth = req.headers.authorization;
    if (!auth) {
        return res.status(401).send({ "message": "Unauthorized User" });
    }
    let token = auth.split(" ")[1];
    if (!token) {
        return res.status(401).send({ "message": "Unauthorized user" });
    }
    jwt.verify(token, process.env.secret_key, (err, success) => {
        if (success) {
            req.user = success;
            next();
        } else {
            res.status(401).send({ "message": "Invalid token" });
        }
    });
}

// Admin Role Middleware
function AuthMiddleware(req, res, next) {
    if (req.user.role != "admin") {
        return res.status(401).send("only Admins are Allowed");
    }
    next();
}

// Health Check Endpoint
app.get('/', (req, res) => {
    res.status(200).send({ message: "Nutrify API is running" });
});

// Register Endpoint
app.post('/register', async (req, res) => {
    try {
        const userCred = req.body;
        userCred.password = await bcrypt.hash(userCred.password, 10);
        await userModel.create(userCred);
        res.status(201).send({ message: "User Created Successfully" });
    } catch (err) {
        console.error("Register error:", err);
        const message = err.code === 11000 ? "Email already registered"
            : Object.values(err.errors || {})[0]?.message || "Registration failed";
        res.status(400).send({ message });
    }
});

// Login Endpoint
app.post("/login", async (req, res) => {
    let userCred = req.body;
    try {
        let data = await userModel.findOne({ email: userCred.email });
        if (!data) {
            return res.send({ "message": "User not found" });
        }
        bcrypt.compare(userCred.password, data.password, (err, success) => {
            if (success) {
                jwt.sign({ id: data._id, role: data.role, email: data.email }, process.env.secret_key, (err, token) => {
                    if (token) {
                        res.send({ "message": "User Login Success", "Token": token });
                    }
                });
            } else {
                res.send({ "message": "Incorrect Password" });
            }
        });
    } catch (err) {
        console.error("Login error:", err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Foods Endpoint
app.get('/foods', middleware, async (req, res) => {
    try {
        let data = await foodModel.find();
        res.send(data);
    } catch (err) {
        res.status(500).send(err);
    }
});

// Searching a specific food
app.get("/foods/:name", middleware, async (req, res) => {
    let userFood = req.params.name;
    try {
        let data = await foodModel.find({ name: { $regex: userFood, $options: 'i' } });
        if (!data || data.length === 0) {
            return res.status(404).send({ "message": "Food Item Not Found" });
        }
        res.status(200).send(data);
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "server failed to load" });
    }
});

// User adding food data into track
app.post("/addfoodTrack", middleware, async (req, res) => {
    let userData = req.body;
    try {
        await trackModel.create(userData);
        res.status(201).send({ "message": "Food Item added To Your Track" });
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Tracking my food I have eaten
app.get("/mytrack/:id", middleware, async (req, res) => {
    let userId = req.params.id;
    try {
        let data = await trackModel.findOne({ userId: userId });
        res.status(200).send(data);
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Getting track data on a specific date
app.get("/mytrack/:id/:date", middleware, async (req, res) => {
    let id = req.params.id;
    let userDate = new Date(req.params.date);
    let stringDate = userDate.getDate() + "/" + (userDate.getMonth() + 1) + "/" + userDate.getFullYear();

    try {
        let data = await trackModel.find({ userId: id, date: stringDate }).populate('userId').populate('foodId');
        res.status(200).send(data);
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Users Endpoint
app.get("/users", middleware, AuthMiddleware, async (req, res) => {
    try {
        let data = await userModel.find();
        res.status(200).send(data);
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Add Food Endpoint
app.post("/addFood", middleware, AuthMiddleware, async (req, res) => {
    let foodData = req.body;
    try {
        await foodModel.create(foodData);
        res.status(201).send({ "message": "Food added succesfully" });
    } catch (err) {
        console.error(err);
        res.status(500).send({ "message": "Server failed to load" });
    }
});

// Connecting to Database and Starting Server
const PORT = process.env.PORT || 3000;

mongoose.connect(process.env.MONGO_URI)
    .then(() => {
        console.log("Connected to Database");
        app.listen(PORT, () => {
            console.log(`Server is running on port ${PORT}`);
        });
    })
    .catch((err) => {
        console.error("MongoDB connection error:", err);
    });
