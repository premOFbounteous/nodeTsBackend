// server.js
// Single-file Node.js backend equivalent of the provided FastAPI app.
// Tech: Express, MongoDB, JSON Web Tokens (HS256), bcrypt, CORS

// ---------- Dependencies ----------
require('dotenv').config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { MongoClient, ObjectId } = require("mongodb");

// ---------- Config ----------
const PORT = process.env.PORT || 8000;

const SECRET_KEY = "supersecretkey123";
const ALGORITHM = "HS256";
const ACCESS_TOKEN_EXPIRE_MINUTES = 15;           // 15 minutes
const REFRESH_TOKEN_EXPIRE_DAYS = 60*24*5 ;    // 10080 days (matches your FastAPI code)

const MONGO_URI = process.env.MONGO_URI
console.log(MONGO_URI)
const DB_NAME = process.env.DB_NAME ;
console.log(DB_NAME)


// ---------- App ----------
const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(
  cors({
    origin: "*",
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

// ---------- Mongo Connection ----------
let db;
async function initMongo() {
  const client = new MongoClient(MONGO_URI, { ignoreUndefined: true });
  await client.connect();
  db = client.db(DB_NAME);
  console.log(`[Mongo] Connected to ${MONGO_URI}/${DB_NAME}`);
}
initMongo().catch((err) => {
  console.error("[Mongo] Connection error:", err);
  process.exit(1);
});

// ---------- Helpers ----------
// Create JWTs (mimic Python's create_access_token / create_refresh_token)
function createAccessToken(payload) {
  // 15 minutes
  return jwt.sign(payload, SECRET_KEY, {
    algorithm: ALGORITHM,
    expiresIn: `${ACCESS_TOKEN_EXPIRE_MINUTES}m`,
  });
}
function createRefreshToken(payload) {

  return jwt.sign(payload, SECRET_KEY, {
    algorithm: ALGORITHM,
    expiresIn: `${REFRESH_TOKEN_EXPIRE_DAYS}d`,
  });
}

// Equivalent to FastAPI's get_current_user dependency
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ detail: "Could not validate credentials" });
  }
  try {
    const payload = jwt.verify(token, SECRET_KEY, { algorithms: [ALGORITHM] });
    const user_id = payload.user_id;
    if (!user_id) {
      return res.status(401).json({ detail: "Invalid token" });
    }
    req.user = { user_id };
    next();
  } catch (e) {
    return res.status(401).json({ detail: "Could not validate credentials" });
  }
}

// Utils (ported for parity; used implicitly in routes)
function paginateArray(items, page = 1, limit = 10) {
  const start = (page - 1) * limit;
  const end = start + limit;
  return items.slice(start, end);
}
function sortItems(items, sort_by) {
  if (sort_by === "price_asc") return [...items].sort((a, b) => (a.price || 0) - (b.price || 0));
  if (sort_by === "price_desc") return [...items].sort((a, b) => (b.price || 0) - (a.price || 0));
  if (sort_by === "rating_asc") return [...items].sort((a, b) => (a.rating || 0) - (b.rating || 0));
  if (sort_by === "rating_desc") return [...items].sort((a, b) => (b.rating || 0) - (a.rating || 0));
  return items;
}

// ---------- Routes ----------

// Base
app.get("/", (_req, res) => {
  res.json({ message: "Welcome to my backend API" });
});

// ---------------- PRODUCTS ----------------
const allowedSorts = ["price", "rating", "title", "id"];

/**
 * GET /products
 * Query: page=1, limit=10, category=?, sort?
 * sort: "field" asc or "-field" desc; allowed fields: price|rating|title|id
 * Response: { total, page, limit, pages, sort, products: [] }
 */
app.get("/products", async (req, res) => {
  try {
    let page = Number(req.query.page ?? 1);
    let limit = Number(req.query.limit ?? 10);
    const category = req.query.category;
    let sort = req.query.sort;

    // Validation like FastAPI
    if (!Number.isFinite(page) || page < 1) page = 1;
    if (!Number.isFinite(limit) || limit < 1) limit = 10;
    if (limit > 100) limit = 100;

    const query = {};
    if (category) query.category = category;

    // Sorting defaults
    let sortField = "id";
    let sortOrder = 1;

    if (typeof sort === "string") {
      sort = sort.trim();
      if (sort.startsWith("-")) {
        sortField = sort.slice(1) || "id";
        sortOrder = -1;
      } else {
        sortField = sort || "id";
      }
      if (!allowedSorts.includes(sortField)) {
        return res.status(400).json({
          detail: `Invalid sort field '${sortField}'. Allowed: ${JSON.stringify(allowedSorts)}`,
        });
      }
    }

    const col = db.collection("ecommerce");

    const total = await col.countDocuments(query);
    const total_pages = Math.max(Math.floor((total + limit - 1) / limit), 1);

    if (page > total_pages) {
      return res.json({
        total,
        page,
        limit,
        pages: total_pages,
        sort: `${sortOrder === -1 ? "-" : ""}${sortField}`,
        products: [],
      });
    }

    const skip = (page - 1) * limit;

    const cursor = col
      .find(query)
      .sort({ [sortField]: sortOrder })
      .skip(skip)
      .limit(limit);

    const products = await cursor
      .map((doc) => ({ ...doc, _id: String(doc._id) }))
      .toArray();

    return res.json({
      total,
      page,
      limit,
      pages: total_pages,
      sort: `${sortOrder === -1 ? "-" : ""}${sortField}`,
      products,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * GET /products/search
 * Query: search_str (required, min_length=1), page=1, limit<=100
 * Response: { total, page, limit, pages, products }
 */
app.get("/products/search", async (req, res) => {
  try {
    const search_str = (req.query.search_str || "").toString();
    if (!search_str || search_str.length < 1) {
      return res.status(422).json({ detail: "Field 'search_str' min_length=1" });
    }

    let page = Number(req.query.page ?? 1);
    let limit = Number(req.query.limit ?? 10);
    if (!Number.isFinite(page) || page < 1) page = 1;
    if (!Number.isFinite(limit) || limit < 1) limit = 10;
    if (limit > 100) limit = 100;

    const query = {
      $or: [
        { title: { $regex: search_str, $options: "i" } },
        { description: { $regex: search_str, $options: "i" } },
      ],
    };

    const col = db.collection("ecommerce");
    const total = await col.countDocuments(query);
    const total_pages = Math.max(Math.floor((total + limit - 1) / limit), 1);

    if (page > total_pages) {
      return res.json({ total, page, limit, pages: total_pages, products: [] });
    }

    const skip = (page - 1) * limit;
    const products = await col
      .find(query)
      .skip(skip)
      .limit(limit)
      .map((doc) => ({ ...doc, _id: String(doc._id) }))
      .toArray();

    return res.json({ total, page, limit, pages: total_pages, products });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * GET /products/:product_id
 */
app.get("/products/:product_id", async (req, res) => {
  try {
    const product_id = Number(req.params.product_id);
    if (!Number.isFinite(product_id)) {
      return res.status(404).json({ detail: `Product ${req.params.product_id} not found` });
    }
    const product = await db.collection("ecommerce").findOne({ id: product_id });
    if (!product) {
      return res.status(404).json({ detail: `Product ${product_id} not found` });
    }
    product._id = String(product._id);
    res.json(product);
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * GET /categories
 */
app.get("/categories", async (_req, res) => {
  try {
    const categories = await db.collection("ecommerce").distinct("category");
    res.json({ count: categories.length, categories });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

// ---------------- USERS ----------------

/**
 * POST /users/register
 * Body: { username, email, password }
 * Response: { message: "User registered", user_id }
 */
app.post("/users/register", async (req, res) => {
  try {
    const { username, email, password } = req.body || {};
    if (!username || !email || !password) {
      return res.status(422).json({ detail: "username, email and password are required" });
    }
    const users = db.collection("users");

    const existsEmail = await users.findOne({ email });
    if (existsEmail) {
      return res.status(400).json({ detail: "Email already registered" });
    }
    const existsUsername = await users.findOne({ username });
    if (existsUsername) {
      return res.status(400).json({ detail: "Username taken" });
    }

    const hashed = bcrypt.hashSync(password, 10);
    const user_id = require("crypto").randomUUID();
    const userDoc = {
      username,
      email,
      password: hashed,
      user_id,
      created_at: new Date(), // matches datetime.utcnow()
    };
    await users.insertOne(userDoc);

    res.json({ message: "User registered", user_id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * POST /users/login
 * Body: { email, password }
 * Response: { access_token, refresh_token, token_type: "bearer" }
 */
app.post("/users/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(422).json({ detail: "email and password are required" });
    }
    const user = await db.collection("users").findOne({ email });
    if (!user) {
      return res.status(404).json({ detail: "User not found" });
    }
    const ok = bcrypt.compareSync(password, user.password);
    if (!ok) {
      return res.status(401).json({ detail: "Incorrect password" });
    }
    const access_token = createAccessToken({ user_id: user.user_id });
    const refresh_token = createRefreshToken({ user_id: user.user_id });
    res.json({ access_token, refresh_token, token_type: "bearer" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * POST /users/refresh
 * FastAPI version expects `refresh_token` as a query param (simple str parameter).
 * We'll accept query param (exact) and also honor JSON body if present.
 * Response: { access_token, refresh_token, token_type: "bearer" }
 */
app.post("/users/refresh", async (req, res) => {
  try {
    const tokenFromQuery = req.query.refresh_token;
    const tokenFromBody = (req.body && req.body.refresh_token) || undefined;
    const refresh_token = tokenFromQuery ?? tokenFromBody;

    if (!refresh_token) {
      return res.status(422).json({ detail: "refresh_token is required" });
    }

    try {
      const payload = jwt.verify(refresh_token, "supersecretkey123", {
        algorithms: [ALGORITHM],
      });
      const user_id = payload.user_id;
      if (!user_id) {
        return res.status(401).json({ detail: "Invalid refresh token" });
      }
      const access_token = createAccessToken({ user_id });
      const new_refresh = createRefreshToken({ user_id });
      return res.json({
        access_token,
        refresh_token: new_refresh,
        token_type: "bearer",
      });
    } catch (e) {
      return res.status(401).json({ detail: "Invalid refresh token" });
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

// ---------------- CART ----------------

/**
 * Serialize cart to match FastAPI response
 */
function serializeCart(cart) {
  return {
    _id: String(cart._id),
    user_id: cart.user_id,
    items: (cart.items || []).map((it) => ({
      product_id: it.product_id,
      quantity: it.quantity,
    })),
  };
}

/**
 * POST /cart/add
 * Body: { product_id, quantity }
 * Auth: Bearer token
 * Response: { message: "Item added to cart" }
 */
app.post("/cart/add", authMiddleware, async (req, res) => {
  try {
    const user_id = req.user.user_id;
    const { product_id, quantity } = req.body || {};

    if (!Number.isFinite(Number(product_id)) || !Number.isFinite(Number(quantity))) {
      return res.status(422).json({ detail: "product_id and quantity must be numbers" });
    }

    const colProducts = db.collection("ecommerce");
    const product = await colProducts.findOne({ id: Number(product_id) });
    if (!product) {
      return res.status(404).json({ detail: "Product not found" });
    }
    if ((product.stock ?? 0) < Number(quantity)) {
      return res
        .status(400)
        .json({ detail: `Only ${product.stock ?? 0} items left in stock` });
    }

    const carts = db.collection("carts");
    const cart = await carts.findOne({ user_id });

    if (!cart) {
      await carts.insertOne({
        user_id,
        items: [{ product_id: Number(product_id), quantity: Number(quantity) }],
      });
    } else {
      let updated = false;
      const items = Array.isArray(cart.items) ? cart.items : [];
      for (const i of items) {
        if (i.product_id === Number(product_id)) {
          const proposed = (i.quantity || 0) + Number(quantity);
          if ((product.stock ?? 0) < proposed) {
            return res
              .status(400)
              .json({ detail: `Only ${product.stock ?? 0} items left in stock` });
          }
          i.quantity = proposed;
          updated = true;
        }
      }
      if (!updated) {
        items.push({ product_id: Number(product_id), quantity: Number(quantity) });
      }
      await carts.updateOne({ user_id }, { $set: { items } });
    }

    res.json({ message: "Item added to cart" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * GET /cart
 * Auth: Bearer token
 * Response: { items: [] } or serialized cart (with _id, user_id, items[product_id, quantity])
 */
app.get("/cart", authMiddleware, async (req, res) => {
  try {
    const user_id = req.user.user_id;
    const cart = await db.collection("carts").findOne({ user_id: String(user_id) });
    if (!cart) {
      return res.json({ items: [] });
    }
    return res.json(serializeCart(cart));
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

/**
 * POST /cart/checkout
 * Auth: Bearer token
 * Response: { message, total, items }
 */
app.post("/cart/checkout", authMiddleware, async (req, res) => {
  try {
    const user_id = req.user.user_id;
    const carts = db.collection("carts");
    const products = db.collection("ecommerce");
    const orders = db.collection("orders");

    const cart = await carts.findOne({ user_id });
    if (!cart || !Array.isArray(cart.items) || cart.items.length === 0) {
      return res.status(400).json({ detail: "Cart is empty" });
    }

    const order_items = [];
    let total = 0;

    // Validate and compute totals, deduct stock
    for (const c of cart.items) {
      const product = await products.findOne({ id: c.product_id });
      if (!product) {
        return res.status(404).json({ detail: `Product ${c.product_id} not found` });
      }
      if ((product.stock ?? 0) < (c.quantity ?? 0)) {
        return res
          .status(400)
          .json({ detail: `Only ${product.stock ?? 0} left for ${product.title}` });
      }

      // Deduct stock
      await products.updateOne(
        { id: c.product_id },
        { $inc: { stock: -Number(c.quantity ?? 0) } }
      );

      order_items.push({
        product_id: product.id,
        title: product.title,
        price: product.price,
        quantity: c.quantity,
      });
      total += Number(product.price) * Number(c.quantity);
    }

    const orderDoc = {
      user_id,
      items: order_items,
      total,
      status: "pending",
    };
    await orders.insertOne(orderDoc);

    // Empty cart
    await carts.updateOne({ user_id }, { $set: { items: [] } });

    res.json({ message: "Order placed successfully", total, items: order_items });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

// ---------------- ORDERS ----------------

/**
 * GET /orders
 * Auth: Bearer token
 * Response: { count, orders }
 */
app.get("/orders", authMiddleware, async (req, res) => {
  try {
    const user_id = req.user.user_id;
    const cursor = db.collection("orders").find({ user_id });
    const orders = await cursor
      .map((o) => ({ ...o, _id: String(o._id) }))
      .toArray();
    res.json({ count: orders.length, orders });
  } catch (err) {
    console.error(err);
    res.status(500).json({ detail: "Internal Server Error" });
  }
});

// ---------- Start ----------
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
