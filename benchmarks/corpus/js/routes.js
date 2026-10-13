const express = require("express");
const users = require("./controllers/users");
const { requireAuth } = require("./auth");

const router = express.Router();

router.get("/users", users.list);
router.get("/users/:id", requireAuth, users.get);
router.get("/users/:id/avatar", users.avatar);
router.get("/lookup", users.lookup);
router.get("/card", users.card);
router.post("/helper", users.helperRoute);

module.exports = router;
