// A view helper: it builds HTML, so whoever calls it with untrusted data is responsible for escaping.
const escapeHtml = require("escape-html");

function renderCard(name) {
  return "<div class='card'>" + name + "</div>";
}

function renderSafeCard(name) {
  return "<div class='card'>" + escapeHtml(name) + "</div>";
}

module.exports = { renderCard, renderSafeCard };
