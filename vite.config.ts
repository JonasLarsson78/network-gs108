import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Tauri kör frontend på en fast port och tål inte att Vite byter port.
export default defineConfig({
  plugins: [vue()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**", "**/crates/**", "**/target/**"] },
  },
});
