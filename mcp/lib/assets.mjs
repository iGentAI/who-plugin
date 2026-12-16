import fs from "node:fs";

const assets = {
  icon: new URL("../../assets/icon-120.png", import.meta.url),
  dashboard: new URL("../ui/dashboard.html", import.meta.url),
};

export function useEmbeddedMcpAssets(paths) {
  Object.assign(assets, paths);
}

export function readMcpAsset(name, encoding) {
  const file = assets[name];
  return fs.existsSync(file) ? fs.readFileSync(file, encoding) : null;
}
