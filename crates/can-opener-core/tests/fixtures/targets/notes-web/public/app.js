const list = document.querySelector("#list");

const render = async (q = "") => {
  const res = await fetch(`/api/notes?q=${encodeURIComponent(q)}`);
  const notes = await res.json();

  list.replaceChildren(
    ...notes.map((n) =>
      Object.assign(document.createElement("li"), { textContent: n.title }),
    ),
  );
};

document.querySelector("#add").addEventListener("click", async () => {
  await fetch("/api/notes", {
    method: "POST",
    body: JSON.stringify({ title: "Untitled", body: "" }),
  });
  await render();
});

document
  .querySelector("#search")
  .addEventListener("input", (e) => render(e.target.value));

render();
