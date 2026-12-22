// node svg2png.js SCALE LIST: LIST has "in.svg<TAB>out.png" lines. Uses an installed JetBrains Mono.
const { chromium } = require("playwright");
const fs = require("fs");
(async () => {
  const [, , scale, list] = process.argv;
  const pairs = fs.readFileSync(list, "utf8").trim().split("\n").map((line) => line.split("\t"));
  const browser = await chromium.launch();
  await Promise.all([0, 1, 2].map(async (worker) => {
    const page = await browser.newPage({ deviceScaleFactor: +scale });
    for (let i = worker; i < pairs.length; i += 3) {
      const svg = fs.readFileSync(pairs[i][0], "utf8")
        .replace(/@font-face\s*{[^}]*}/g, "").replace(/Fira Code/g, "JetBrains Mono");
      const [, w, h] = svg.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/);
      await page.setViewportSize({ width: Math.ceil(w), height: Math.ceil(h) });
      await page.setContent(`<body style="margin:0;background:transparent">${svg}</body>`);
      await page.locator("svg").first().screenshot({ path: pairs[i][1], omitBackground: true });
    }
  }));
  await browser.close();
})();
