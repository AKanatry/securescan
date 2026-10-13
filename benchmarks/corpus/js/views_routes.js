// Corpus: the routes that render views/profile.ejs and views/card.hbs.
const express = require("express");
const app = express();

app.get("/profile", (req, res) => {
  res.render("profile", {
    name: req.query.name,
    bio: req.query.bio,
    comments: req.body.comments,
    pageId: parseInt(req.query.page, 10),
  });
});

app.get("/card", (req, res) => {
  res.render("card", {
    title: req.query.title,
    summary: req.query.summary,
    tags: req.body.tags,
    pageId: Number(req.query.page),
  });
});
