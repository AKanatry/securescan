// Corpus: Hapi routes are configuration objects; server.auth is server state.
const Hapi = require("@hapi/hapi");
const { exec } = require("child_process");

const init = async () => {
  const server = Hapi.server({ port: 3000 });

  server.route({
    method: "GET",
    path: "/ping",
    handler: (request, h) => {
      exec("ping -c1 " + request.query.host); // VULN: SS002
      return "sent";
    },
  });

  server.route([
    {
      method: "GET",
      path: "/go",
      options: { handler: (request, h) => h.redirect(request.query.next) }, // VULN: SS009
    },
    {
      method: "GET",
      path: "/home",
      handler: (request, h) => h.redirect("/users/" + request.auth.credentials.id),
    },
  ]);
  await server.start();
};
init();
