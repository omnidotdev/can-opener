// Quillpad server: static files plus a small notes API
// CANARY-CODE-7f3a

const notes = [];
let nextId = 1;

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

const csvCell = (value) => `"${String(value).replaceAll('"', '""')}"`;

const exportCsv = () => {
  const lines = notes.map((n) =>
    [n.id, n.title, n.body].map(csvCell).join(","),
  );

  return new Response(["id,title,body", ...lines].join("\n"), {
    headers: { "content-type": "text/csv" },
  });
};

Bun.serve({
  port: 3000,
  async fetch(req) {
    const url = new URL(req.url);

    if (url.pathname === "/api/notes" && req.method === "GET") {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();

      return json(notes.filter((n) => n.title.toLowerCase().includes(q)));
    }

    if (url.pathname === "/api/notes" && req.method === "POST") {
      const note = { id: nextId++, ...(await req.json()) };

      notes.push(note);

      return json(note, 201);
    }

    if (url.pathname === "/api/export.csv") {
      return exportCsv();
    }

    const file = Bun.file(
      `public${url.pathname === "/" ? "/index.html" : url.pathname}`,
    );

    return (await file.exists()) ? new Response(file) : json({}, 404);
  },
});
