// Loads the wallet, which is written in Rust and compiled to WebAssembly.
import init, { start } from "/pkg/yive.js";

const say = (text) => { document.getElementById("loading-text").textContent = text; };

try {
  await init({ module_or_path: "/pkg/yive_bg.wasm" });
  const run = start("yive");
  document.getElementById("loading").classList.add("gone");
  await run;
} catch (e) {
  console.error(e);
  document.getElementById("loading").classList.remove("gone");
  say("The wallet could not start in this browser. Try an up-to-date Chrome, Firefox, Safari or Edge. (" + e + ")");
}
