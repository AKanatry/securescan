// Corpus: AWS Lambda handlers read the event.
const { exec } = require("child_process");
const https = require("https");

exports.handler = async (event) => {
  exec("echo " + event.queryStringParameters.name); // VULN: SS002
  return { statusCode: 200, body: "ok" };
};

exports.scheduled = async (event) => {
  exec("echo " + event.name);
};
