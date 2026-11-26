import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { generated } from '../infra/cli.mjs';
import { inspectContents } from '../src/rules.mjs';

const text = 'BT /F1 14 Tf 50 740 Td (Synthetic Tailspin toy blueprint - no real IP) Tj ET\n';
const objects = [
  '<< /Type /Catalog /Pages 2 0 R >>',
  '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
  '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
  '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  `<< /Length ${Buffer.byteLength(text)} >>\nstream\n${text}endstream`
];
let pdf = '%PDF-1.7\n';
const offsets = [0];
for (const [i, object] of objects.entries()) {
  offsets.push(Buffer.byteLength(pdf));
  pdf += `${i + 1} 0 obj\n${object}\nendobj\n`;
}
const xref = Buffer.byteLength(pdf);
pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
pdf += offsets.slice(1).map(offset => `${String(offset).padStart(10, '0')} 00000 n \n`).join('');
pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
const bytes = Buffer.from(pdf);
await inspectContents('toy-blueprint.pdf', bytes);
try {
  await inspectContents('disguised.jpg', bytes);
  throw new Error('Fixture content/type validation unexpectedly allowed a PDF disguised as JPEG');
} catch (error) {
  if (!error.message.startsWith('Content/type mismatch:')) throw error;
}
const directory = path.join(generated, 'sample-files');
await mkdir(directory, { recursive: true });
const files = {
  'toy-blueprint.json': '{"toy":"train","parts":12,"material":"wood"}\n',
  'production-report.json': '{"batch":42,"produced":250,"defects":2}\n',
  'secret-blueprint.step': 'ISO-10303-21;\n/* SYNTHETIC BLOCKED-TYPE FIXTURE, NOT REAL CAD IP */\nEND-ISO-10303-21;\n',
  'toy-blueprint.pdf': bytes,
  'disguised.jpg': bytes
};
for (const [name, value] of Object.entries(files)) await writeFile(path.join(directory, name), value);
console.log(`Created five synthetic browser-upload fixtures in ${directory}; PDF/JPEG mismatch verified.`);
