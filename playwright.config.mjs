/* Cyber Visual — testes no navegador (Playwright), rodando contra o site montado em dist/.
   npm run build && npm run e2e */
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'tests',
  timeout: 45000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['github']] : 'list',
  use: { baseURL: 'http://localhost:4173', trace: 'retain-on-failure' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'celular', use: { ...devices['Pixel 7'] } }
  ],
  webServer: { command: 'python3 -m http.server 4173 --directory dist', port: 4173, reuseExistingServer: !process.env.CI, stdout: 'ignore', stderr: 'ignore' }
});
