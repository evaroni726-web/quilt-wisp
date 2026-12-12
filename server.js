import http from "node:http";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";

const PORT = Number(process.env.PORT || 8080);

const server = http.createServer((req, res) => {
  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Access-Control-Allow-Origin": "*"
  });
  res.end("quilt-wisp online");
});

server.on("upgrade", (req, socket, head) => {
  try {
    const pathname = new URL(req.url ?? "/", "http://localhost").pathname;
    if (pathname === "/wisp" || pathname === "/wisp/") {
      req.url = "/wisp/";
      wisp.routeRequest(req, socket, head);
      return;
    }
  } catch {}
  socket.destroy();
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`quilt-wisp listening on port ${PORT}`);
});
