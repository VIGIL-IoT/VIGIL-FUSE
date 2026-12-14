import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL(".", import.meta.url));

export default {
  root: resolve(root, "site"),
  base: "/",
  publicDir: false,
  build: {
    outDir: resolve(root, "dist"),
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    reportCompressedSize: false,
    target: "es2020",
    rollupOptions: {
      input: {
        home: resolve(root, "site/index.html"),
        modelBenchmark: resolve(root, "site/benchmarks/model/index.html"),
        fuseInAction: resolve(root, "site/fuse-in-action/index.html"),
        fuseInActionAll: resolve(root, "site/fuse-in-action/all/index.html"),
        fuseInActionMethodology: resolve(root, "site/fuse-in-action/methodology/index.html")
      }
    }
  }
};
