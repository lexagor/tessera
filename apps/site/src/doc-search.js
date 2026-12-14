const search = document.getElementById("doc-search");
const sidebar = search?.closest(".sidebar");
const list = sidebar?.querySelector("ul");
const empty = sidebar?.querySelector(".doc-search-empty");
let index = null;
let loading = null;

function slugFor(item) {
  const href = item.querySelector("a")?.getAttribute("href") ?? "";
  return href.replace(/^\/docs\//, "").replace(/\.html$/, "");
}

function apply() {
  if (!search || !list) return;
  const q = search.value.trim().toLowerCase();
  const bodyMatches = new Set();
  if (q && index) {
    for (const entry of index) {
      if (
        String(entry.title ?? "").includes(q) ||
        String(entry.text ?? "").includes(q)
      ) {
        bodyMatches.add(entry.slug);
      }
    }
  }
  let visible = 0;
  list.querySelectorAll("li").forEach((item) => {
    const titleMatch = !q || item.textContent.toLowerCase().includes(q);
    const match = !q || (index ? bodyMatches.has(slugFor(item)) : titleMatch);
    item.style.display = match ? "" : "none";
    if (match) visible += 1;
  });
  if (empty) empty.hidden = !q || visible > 0;
}

function loadIndex() {
  if (index) return Promise.resolve();
  if (loading) return loading;
  loading = fetch("/docs-search.json")
    .then((response) => (response.ok ? response.json() : []))
    .then((data) => {
      index = Array.isArray(data) ? data : [];
    })
    .catch(() => {
      index = [];
    })
    .finally(() => {
      loading = null;
    });
  return loading;
}

search?.addEventListener("input", () => {
  apply();
  if (search.value.trim()) void loadIndex().then(apply);
});
search?.addEventListener("focus", () => void loadIndex());
