// Temporary observer inside the real dsh SDK profile; no turn or model.
import fs from "node:fs";
export const name = "galport-probe", inject = ["tools"];
export function apply(ctx) {
  const prefix = "mcp__galport__";
  const timer = setInterval(async () => {
    const tools = ctx.tools.schemas().map(t => t.name)
      .filter(n => n.startsWith(prefix)).map(n => n.slice(prefix.length)).sort();
    if (tools.length < 4) return;
    clearInterval(timer);
    const results = [];
    for (const req of JSON.parse(fs.readFileSync("requests.json", "utf8"))) {
      if (!tools.includes(req.tool)) throw Error("not a registered GalPort tool");
      const out = await ctx.tools.execute({callId: "query-" + results.length,
        name: prefix + req.tool, arguments: req.arguments, signal: AbortSignal.timeout(15000)});
      results.push({isError: out.isError, content: out.content, value: out.value});
    }
    fs.writeFileSync("results.tmp", JSON.stringify({tools, results}));
    fs.renameSync("results.tmp", "responses.json");
  }, 150);
  ctx.on("dispose", () => clearInterval(timer));
}
