import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({plugins:[react()],base:"/identity-ui/",build:{outDir:"dist-cloud-identity",rollupOptions:{input:"cloud-identity.html"},emptyOutDir:true}});
