import { createServer } from "node:https";
import { appendFile, readFile } from "node:fs/promises";
import { join } from "node:path";

const directory = process.env.TIWIZI_FIXTURE_DIR;
const certificate = process.env.TIWIZI_TLS_CERT;
const privateKey = process.env.TIWIZI_TLS_KEY;
if (!directory || !certificate || !privateKey)
  throw new Error("FIXTURE_CONFIGURATION_REQUIRED");

const server = createServer(
  { cert: await readFile(certificate), key: await readFile(privateKey) },
  async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    await appendFile(
      join(directory, "requests.jsonl"),
      `${JSON.stringify({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString("utf8") })}\n`,
    );
    const files = { "/issuer": "controller.json", "/status": "status.json" };
    const file = request.method === "GET" && files[request.url];
    if (!file) {
      response.writeHead(404).end();
      return;
    }
    try {
      const body = await readFile(join(directory, file));
      response.writeHead(200, {
        "content-type": "application/ld+json",
        "content-length": body.length,
      });
      response.end(body);
    } catch {
      // Simulate a disconnected upstream for the selected document.
      request.socket.destroy();
    }
  },
);
server.listen(443, "11.0.0.1", () =>
  process.stdout.write("HTTPS_FIXTURE_READY\n"),
);
