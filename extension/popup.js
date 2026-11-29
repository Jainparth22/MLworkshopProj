import { createChecker } from "./linkcheck.js";

const input = document.getElementById("link");
const result = document.getElementById("result");
const json = (name) => fetch(name).then((response) => response.json());

const ready = Promise.all([
  json("model.json"),
  json("suffixes.json"),
  json("popular.json").catch(() => []), // optional
]).then(([model, suffixes, popular]) => createChecker(model, suffixes, popular));

// Built with textContent only, so a hostile link cannot inject markup.
function line(tag, text, parent = result) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.appendChild(element);
  return element;
}

async function show(link) {
  result.replaceChildren();
  result.className = "";
  try {
    const check = await ready;
    const r = check(link);
    result.className = r.verdict;
    line("h2", r.label);
    line("p", `Site: ${r.site}`);
    line("p", r.wellKnown ? "A well-known site, so the model score is not used."
                          : `Model score: ${Math.round(r.modelScore * 100)} / 100 (site name only)`);
    const list = line("ul", "");
    r.warnings.forEach((warning) => line("li", warning.message, list));
  } catch (error) {
    line("p", error.message);
  }
}

document.getElementById("form").addEventListener("submit", (event) => {
  event.preventDefault();
  show(input.value);
});

async function start() {
  let link = location.hash ? decodeURIComponent(location.hash.slice(1)) : "";
  if (!link && globalThis.chrome?.tabs) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.url?.startsWith("http")) link = tab.url;
  }
  if (link) {
    input.value = link;
    show(link);
  }
}
start();
