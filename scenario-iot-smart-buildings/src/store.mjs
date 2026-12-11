import sql from 'mssql';

export class SqlStore {
  constructor(config) {
    this.pool = new sql.ConnectionPool({
      server: config.sqlHost, port: 1433, database: 'BuildingInsights',
      user: 'building_tee', password: config.sqlPassword,
      options: { encrypt: true, trustServerCertificate: false,
        cryptoCredentialsDetails: { ca: config.ca } },
      pool: { max: 3, min: 0, idleTimeoutMillis: 30000 },
      connectionTimeout: 20000, requestTimeout: 15000
    });
    this.pool.on('error', error => console.error(JSON.stringify({ event: 'sql-pool-error', code: error.code })));
    this.connected = false;
    this.snapshots = 0;
    this.lastWriteAt = null;
  }
  async connect() {
    await this.pool.connect();
    const result = await this.pool.request().query('SELECT COUNT_BIG(*) AS count FROM dbo.Snapshots');
    this.snapshots = Number(result.recordset[0].count);
    this.connected = true;
  }
  async write(batchId, snapshot) {
    try {
      const result = await this.pool.request().input('batch', sql.UniqueIdentifier, batchId)
        .input('at', sql.DateTime2, new Date(snapshot.generatedAt))
        .input('payload', sql.NVarChar(sql.MAX), JSON.stringify(snapshot))
        .execute('dbo.SaveSnapshot');
      if (!result.recordset[0].inserted) return false;
      this.connected = true;
      this.snapshots = Number(result.recordset[0].count);
      this.lastWriteAt = snapshot.generatedAt;
      return true;
    } catch (error) {
      this.connected = false;
      throw error;
    }
  }
  async latest() {
    const result = await this.pool.request().query('SELECT TOP (1) Payload FROM dbo.Snapshots ORDER BY CapturedAt DESC');
    return result.recordset.length ? JSON.parse(result.recordset[0].Payload) : null;
  }
  status() {
    return { connected: this.connected, engine: 'SQL Server 2022 Developer', confidentialVm: true,
      snapshots: this.snapshots, lastWriteAt: this.lastWriteAt };
  }
}
