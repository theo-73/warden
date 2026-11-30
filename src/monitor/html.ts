import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

function loadMonitorAsset(filename: string): string {
  const candidates = [
    join(__dirname, '../../pkg/monitor/assets', filename),
    join(__dirname, '../../../pkg/monitor/assets', filename),
    join(process.cwd(), 'pkg/monitor/assets', filename),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return readFileSync(candidate, 'utf-8');
    }
  }
  throw new Error(`Monitor asset not found: ${filename} (searched ${candidates.join(', ')})`);
}

export const MONITOR_HTML = loadMonitorAsset('index.html');
export const MONITOR_CSS = loadMonitorAsset('styles.css');
export const MONITOR_JS = loadMonitorAsset('app.js');
