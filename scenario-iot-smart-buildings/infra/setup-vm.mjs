import { execFileSync } from 'node:child_process';
import { randomBytes, createCipheriv, createPublicKey, publicEncrypt, constants } from 'node:crypto';
import { readFile, writeFile, mkdir, chmod } from 'node:fs/promises';
import path from 'node:path';

const config = JSON.parse(Buffer.from(process.env.IOT_METADATA, 'base64').toString('utf8'));
const run = (command, args, options = {}) => execFileSync(command, args, { encoding: 'utf8', ...options });
const save = async (filename, value, mode = 0o600) => {
  await writeFile(filename, typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(value), { mode });
  await chmod(filename, mode);
};
const tlsRoot = '/etc/iot/tls';
await mkdir(tlsRoot, { recursive: true, mode: 0o700 });
let runtime;
try { runtime = JSON.parse(await readFile('/etc/iot/private.json', 'utf8')); }
catch (error) {
  if (error.code !== 'ENOENT') throw error;
  run('openssl', ['req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '90',
    '-keyout', `${tlsRoot}/ca.key`, '-out', `${tlsRoot}/ca.crt`, '-subj', '/CN=Contoso smart building demo CA',
    '-addext', 'basicConstraints=critical,CA:TRUE'], { stdio: 'ignore' });
  for (const name of ['tee', 'sql']) {
    const hostname = `${name}.building.internal`;
    run('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${tlsRoot}/${name}.key`,
      '-out', `${tlsRoot}/${name}.csr`, '-subj', `/CN=${hostname}`], { stdio: 'ignore' });
    await save(`${tlsRoot}/${name}.ext`, `subjectAltName=DNS:${hostname}\nextendedKeyUsage=serverAuth\n`);
    run('openssl', ['x509', '-req', '-in', `${tlsRoot}/${name}.csr`, '-CA', `${tlsRoot}/ca.crt`,
      '-CAkey', `${tlsRoot}/ca.key`, '-CAcreateserial', '-out', `${tlsRoot}/${name}.crt`,
      '-days', '90', '-extfile', `${tlsRoot}/${name}.ext`], { stdio: 'ignore' });
  }
  runtime = {
    sqlPassword: `Aa1!${randomBytes(32).toString('base64url')}`, ingestToken: randomBytes(32).toString('base64url'),
    sqlHost: 'sql.building.internal', evidenceUrl: 'https://sql.building.internal:9444',
    vmId: config.guestVmId, ca: await readFile(`${tlsRoot}/ca.crt`, 'utf8'),
    teeCert: await readFile(`${tlsRoot}/tee.crt`, 'utf8'), teeKey: await readFile(`${tlsRoot}/tee.key`, 'utf8')
  };
  await save('/etc/iot/private.json', runtime);
  await save('/etc/iot/sql.env', `ACCEPT_EULA=Y\nMSSQL_PID=Developer\nMSSQL_SA_PASSWORD=Aa1!${randomBytes(32).toString('base64url')}\n`);
}
await mkdir('/var/lib/iot-sql', { recursive: true });
run('chown', ['10001:0', '/var/lib/iot-sql']);
await mkdir('/etc/iot/sql-tls', { recursive: true, mode: 0o755 });
await chmod('/etc/iot/sql-tls', 0o755);
for (const name of ['sql.crt', 'sql.key']) {
  await save(`/etc/iot/sql-tls/${name}`, await readFile(`${tlsRoot}/${name}`), 0o640);
  run('chown', ['10001:0', `/etc/iot/sql-tls/${name}`]);
}
await save('/etc/iot/mssql.conf', '[network]\ntlscert = /var/opt/mssql/certs/sql.crt\ntlskey = /var/opt/mssql/certs/sql.key\ntlsprotocols = 1.2\nforceencryption = 1\n', 0o644);
const containerExists = run('docker', ['ps', '-a', '--filter', 'name=^iot-sql$', '--format', '{{.Names}}']).trim() === 'iot-sql';
if (!containerExists) {
  run('docker', ['pull', 'mcr.microsoft.com/mssql/server:2022-latest'], { stdio: 'ignore' });
  const image = run('docker', ['image', 'inspect', 'mcr.microsoft.com/mssql/server:2022-latest',
    '--format', '{{index .RepoDigests 0}}']).trim();
  await save('/etc/iot/sql-image.txt', image, 0o644);
  run('docker', ['run', '-d', '--name', 'iot-sql', '--restart', 'unless-stopped', '--memory', '5g',
    '--env-file', '/etc/iot/sql.env', '-p', '10.50.2.4:1433:1433',
    '-v', '/var/lib/iot-sql:/var/opt/mssql', '-v', '/etc/iot/sql-tls:/var/opt/mssql/certs:ro',
    '-v', '/etc/iot/mssql.conf:/var/opt/mssql/mssql.conf:ro', image], { stdio: 'ignore' });
}
const saPassword = (await readFile('/etc/iot/sql.env', 'utf8')).split('\n')
  .find(line => line.startsWith('MSSQL_SA_PASSWORD=')).slice('MSSQL_SA_PASSWORD='.length);
const sqlEnv = { ...process.env, SQLCMDPASSWORD: saPassword };
const sql = query => run('docker', ['exec', '-e', 'SQLCMDPASSWORD', '-i', 'iot-sql',
  '/opt/mssql-tools18/bin/sqlcmd', '-S', 'localhost', '-U', 'sa', '-C', '-b'], { env: sqlEnv, input: query, stdio: ['pipe', 'pipe', 'pipe'] });
let ready = false;
for (let attempt = 0; attempt < 90; attempt++) {
  try { sql('SELECT 1\nGO\n'); ready = true; break; }
  catch { await new Promise(resolve => setTimeout(resolve, 3000)); }
}
if (!ready) throw new Error('SQL Server did not become ready; inspect docker logs iot-sql');
sql(`IF DB_ID('BuildingInsights') IS NULL CREATE DATABASE BuildingInsights;
GO
ALTER DATABASE BuildingInsights SET RECOVERY SIMPLE;
GO
USE BuildingInsights;
GO
IF OBJECT_ID('dbo.Snapshots') IS NULL
BEGIN
 CREATE TABLE dbo.Snapshots (
  BatchId uniqueidentifier NOT NULL CONSTRAINT PK_Snapshots PRIMARY KEY,
  CapturedAt datetime2 NOT NULL,
  Payload nvarchar(max) NOT NULL CONSTRAINT CK_SnapshotJson CHECK (ISJSON(Payload)=1)
 );
 CREATE INDEX IX_SnapshotTime ON dbo.Snapshots(CapturedAt DESC);
END
GO
CREATE OR ALTER PROCEDURE dbo.SaveSnapshot @batch uniqueidentifier, @at datetime2, @payload nvarchar(max)
AS
BEGIN
 SET NOCOUNT ON;
 SET XACT_ABORT ON;
 DECLARE @inserted bit = 0;
 BEGIN TRANSACTION;
 IF NOT EXISTS (SELECT 1 FROM dbo.Snapshots WITH (UPDLOCK,HOLDLOCK) WHERE BatchId=@batch)
 BEGIN
  INSERT INTO dbo.Snapshots(BatchId,CapturedAt,Payload) VALUES (@batch,@at,@payload);
  SET @inserted = 1;
 END;
 DELETE FROM dbo.Snapshots WHERE CapturedAt < DATEADD(hour,-24,SYSUTCDATETIME());
 COMMIT;
 SELECT @inserted AS inserted, COUNT_BIG(*) AS count FROM dbo.Snapshots;
END
GO
USE master;
IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name='building_tee')
 CREATE LOGIN building_tee WITH PASSWORD='${runtime.sqlPassword}', CHECK_POLICY=ON;
GO
USE BuildingInsights;
IF USER_ID('building_tee') IS NULL CREATE USER building_tee FOR LOGIN building_tee;
GRANT SELECT ON dbo.Snapshots TO building_tee;
GRANT EXECUTE ON dbo.SaveSnapshot TO building_tee;
GO
`);
const key = randomBytes(32);
const iv = randomBytes(12);
const aad = Buffer.from(`Contoso smart building ${config.suffix}`);
const cipher = createCipheriv('aes-256-gcm', key, iv);
cipher.setAAD(aad);
const ciphertext = Buffer.concat([cipher.update(JSON.stringify(runtime), 'utf8'), cipher.final()]);
const envelope = { algorithm: 'A256GCM', keyId: config.publicKey.kid,
  wrappedKey: publicEncrypt({ key: createPublicKey({ key: { ...config.publicKey, kty: 'RSA' }, format: 'jwk' }),
    padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, key).toString('base64'),
  iv: iv.toString('base64'), aad: aad.toString('base64'), tag: cipher.getAuthTag().toString('base64'),
  ciphertext: ciphertext.toString('base64') };
key.fill(0);
await save('/opt/iot/envelope.json', envelope, 0o644);
await save('/etc/iot/web.json', { teeUrl: 'https://tee.building.internal:8443', ca: runtime.ca }, 0o644);
await save('/etc/iot/simulator.json', { teeUrl: 'https://tee.building.internal:8443',
  ca: runtime.ca, ingestToken: runtime.ingestToken }, 0o640);
run('chown', ['root:iot-simulator', '/etc/iot/simulator.json']);
await save('/etc/iot/evidence-service.json', { issuer: config.maaEndpoint }, 0o600);
for (const name of ['web', 'simulator']) {
  await save(`/etc/systemd/system/iot-${name}.service`, `[Unit]
Description=Contoso smart building ${name}
After=network-online.target
Wants=network-online.target
[Service]
User=iot-${name}
Group=iot-${name}
Environment=IOT_CONFIG=/etc/iot/${name}.json
ExecStart=/usr/bin/node /opt/iot/source/src/host.mjs ${name}
WorkingDirectory=/opt/iot/source
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
RestrictSUIDSGID=true
UMask=0077
[Install]
WantedBy=multi-user.target
`, 0o644);
}
await save('/etc/systemd/system/iot-evidence.service', `[Unit]
Description=Contoso confidential VM hardware evidence
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/opt/iot/attestation-venv/bin/python /opt/iot/source/infra/evidence.py
WorkingDirectory=/run/iot
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true
UMask=0077
[Install]
WantedBy=multi-user.target
`, 0o644);
const domain = new URL(config.dashboardUrl).hostname;
await save('/etc/caddy/Caddyfile', `${domain} {
 encode gzip
 header Strict-Transport-Security "max-age=31536000"
 reverse_proxy 127.0.0.1:8088
}
`, 0o644);
