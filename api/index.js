import { AsyncLocalStorage } from 'node:async_hooks';
import { existsSync } from 'node:fs';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import PDFDocument from 'pdfkit';

const CANONICAL_HOST = process.env.CANONICAL_HOST || 'admin.dulcecapricho.ugaldegroup.com';
const SITE_TITLE = "Dulce Capricho | Portal Administrativo";
const SITE_DESCRIPTION = 'Gestión de clientes, pedidos, pasteles, postres y pagos.';
const SITE_URL = `https://${CANONICAL_HOST}/`;
const SOCIAL_IMAGE_URL = `https://${CANONICAL_HOST}/img/sello-etiqueta-frambuesa.png`;
const accessContext = new AsyncLocalStorage();
let pool;
let quoteCleanupAfter = 0;
async function purgeExpiredQuotes() {
  if (Date.now() < quoteCleanupAfter) return;
  quoteCleanupAfter = Date.now() + 60 * 60 * 1000;
  try {
    await query('DELETE FROM cotizaciones WHERE creada <= NOW() - INTERVAL 20 DAY');
  } catch (error) {
    quoteCleanupAfter = 0;
    console.error('[cotizaciones] No se pudo ejecutar la limpieza',error.code);
  }
}
let snapshotSchemaPromise;
let portalSchemaPromise;
function db() {
  if (!pool) {
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL no está configurada');
    const u = new URL(process.env.DATABASE_URL);
    pool = mysql.createPool({
      host: u.hostname,
      port: Number(u.port || 3306),
      user: decodeURIComponent(u.username),
      password: decodeURIComponent(u.password),
      database: u.pathname.replace(/^\//, '') || 'disenos',
      connectionLimit: 4,
      ssl: process.env.DB_SSL === 'false' ? undefined : { rejectUnauthorized: false }
    });
  }
  return pool;
}

const secret = () => process.env.SESSION_SECRET || 'development-only-change-me';
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#039;' }[c]));
const money = (value) => `${Number(value || 0).toLocaleString("es-MX", {style: "currency", currency: "MXN"})} MXN`;
const sqlDate = (value) => value ? new Date(value).toISOString().slice(0, 10) : '';
const capitalizeMonth = value => value.replace(/(^| de )([a-záéíóú])/u, (_, prefix, initial) => prefix + initial.toUpperCase());
const displayDate = (value) => value ? capitalizeMonth(new Date(`${sqlDate(value)}T12:00:00`).toLocaleDateString('es-MX', { day:'2-digit', month:'long', year:'numeric' })) : 'Sin fecha';
const displayTime = (value) => { const match=String(value || '').match(/^(\d{1,2}):(\d{2})/); if (!match) return 'Sin hora'; const date=new Date(2000,0,1,Number(match[1]),Number(match[2])); return date.toLocaleTimeString('es-MX',{hour:'numeric',minute:'2-digit'}); };
const deliveryDateTimeInput = (dateValue,timeValue) => dateValue ? `${sqlDate(dateValue)}T${String(timeValue||'00:00').slice(0,5)}` : '';
const displayDeliveryDateTime = (dateValue,timeValue) => dateValue ? `${displayDate(dateValue)} · ${displayTime(timeValue)}` : 'Sin fecha y hora';
const shiftDate = (value, days) => { if (!value) return ''; const date=new Date(`${sqlDate(value)}T12:00:00`); date.setDate(date.getDate()+days); return date.toISOString().slice(0,10); };
const mysqlDateTime = (value) => value ? `${String(value).replace('T',' ').slice(0,16)}:00` : new Date();
const localDateTimeInput = (value) => {
  if (!value) return '';
  const parts = new Intl.DateTimeFormat('en-CA',{timeZone:'America/Mexico_City',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(new Date(value));
  const get = type => parts.find(part=>part.type===type)?.value || '';
  return `${get('year')}-${get('month')}-${get('day')}T${get('hour')}:${get('minute')}`;
};
const discountAmountForPackage = (discount, packagePrice) => {
  const price=Math.max(0,Number(packagePrice)||0);
  if(!discount)return 0;
  const value=Math.max(0,Number(discount.valor)||0);
  const amount=discount.tipo==='porcentaje'?price*Math.min(value,100)/100:Math.min(value,price);
  return Math.round(amount*100)/100;
};
const cookieValue = (req, name) => (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith(`${name}=`))?.slice(name.length + 1);

function session(req) {
  const token = cookieValue(req, 'ugalde_session');
  if (!token) return null;
  const [payload, sig] = decodeURIComponent(token).split('.');
  if (!payload || !sig) return null;
  const expected = crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return data.exp > Date.now() ? data : null;
  } catch { return null; }
}

function sessionCookie(user) {
  const payload = Buffer.from(JSON.stringify({ user, exp: Date.now() + 1000 * 60 * 60 * 12 })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret()).update(payload).digest('base64url');
  return `ugalde_session=${encodeURIComponent(`${payload}.${sig}`)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200`;
}
function clearCookie() { return 'ugalde_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'; }
function passwordValid(password) { return String(password || '').length >= 8 && /[A-ZÁÉÍÓÚÑ]/u.test(password) && /[a-záéíóúñ]/u.test(password) && /[^A-Za-zÁÉÍÓÚÑáéíóúñ0-9]/u.test(password); }
async function passwordMatches(password, hash) { return Boolean(hash) && ((String(hash).startsWith('$2') && await bcrypt.compare(String(password || ''),hash)) || hash === password); }
function signedCookie(name,data,maxAge=1800) {
  const payload=Buffer.from(JSON.stringify({...data,exp:Date.now()+maxAge*1000})).toString('base64url');
  const sig=crypto.createHmac('sha256',secret()).update(payload).digest('base64url');
  return `${name}=${encodeURIComponent(`${payload}.${sig}`)}; Path=/admin/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function verifySignedCookie(req,name) {
  const token=cookieValue(req,name); if(!token)return null;
  const [payload,sig]=decodeURIComponent(token).split('.'); if(!payload||!sig)return null;
  const expected=crypto.createHmac('sha256',secret()).update(payload).digest('base64url');
  if(sig.length!==expected.length||!crypto.timingSafeEqual(Buffer.from(sig),Buffer.from(expected)))return null;
  try { const data=JSON.parse(Buffer.from(payload,'base64url').toString()); return data.exp>Date.now()?data:null; } catch { return null; }
}
function send(res, status, content, headers = {}) { res.statusCode = status; Object.entries(headers).forEach(([k,v]) => res.setHeader(k,v)); res.end(content); }
function html(res, content, status = 200, headers = {}) { send(res, status, content, { 'Content-Type':'text/html; charset=utf-8', ...headers }); }
function redirect(res, location, headers = {}) { send(res, 302, '', { Location:location, ...headers }); }
async function formBody(req) { const chunks=[]; for await (const chunk of req) chunks.push(chunk); return new URLSearchParams(Buffer.concat(chunks).toString()); }
function deliveryParts(value,eventDate,eventTime) {
  const raw=String(value||'');
  if(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(raw))return {date:raw.slice(0,10),time:raw.slice(11,16)};
  const date=String(eventDate||'')||null,time=String(eventTime||'').slice(0,5);
  if(!date||!time)return {date,time:null};
  const [hour,minute]=time.split(':').map(Number);
  return {date,time:`${String(Math.max(0,hour-2)).padStart(2,'0')}:${String(minute).padStart(2,'0')}`};
}
function liquidationDeadline(eventDate, eventTime) {
  if (!eventDate || !eventTime) return null;
  const [hour, minute] = String(eventTime).split(':').map(Number);
  const minutes = Math.max(0, hour * 60 + minute - 120);
  return `${eventDate} ${String(Math.floor(minutes/60)).padStart(2,'0')}:${String(minutes%60).padStart(2,'0')}:00`;
}

function orderDesignImage(form) {
  const data=String(form.get('diseno_imagen_data')||'');
  if(!data)return null;
  const match=data.match(/^data:(image\/[a-z0-9.+-]+);base64,([a-z0-9+/=]+)$/i);
  if(!match)throw new Error('La foto del diseño no tiene un formato de imagen válido.');
  const buffer=Buffer.from(match[2],'base64');
  if(!buffer.length||buffer.length>3*1024*1024)throw new Error('La foto del diseño debe pesar máximo 3 MB.');
  return {data:buffer,mime:match[1].toLowerCase(),name:String(form.get('diseno_imagen_nombre')||'diseno').slice(0,255)};
}
const orderImageUploadScript = () => `<script>(()=>{document.querySelectorAll('.order-image-form').forEach(form=>{const file=form.querySelector('[data-order-design-file]'),data=form.querySelector('[data-order-design-data]'),name=form.querySelector('[data-order-design-name]'),preview=form.querySelector('[data-order-design-preview]');if(!file||!data)return;file.addEventListener('change',()=>{const image=file.files?.[0];data.value='';name.value='';if(!image){if(preview)preview.hidden=true;return}if(!image.type.startsWith('image/')){file.value='';alert('Selecciona un archivo de imagen válido.');return}if(image.size>3*1024*1024){file.value='';alert('La foto del diseño debe pesar máximo 3 MB.');return}const reader=new FileReader();reader.addEventListener('load',()=>{data.value=String(reader.result||'');name.value=image.name;if(preview){preview.src=data.value;preview.hidden=false}});reader.readAsDataURL(image)});form.addEventListener('submit',event=>{if(file.files?.length&&!data.value){event.preventDefault();alert('Espera un momento mientras termina de cargarse la imagen.')}})})})();</script>`;
async function query(sql, params = []) { const [rows] = await db().execute(sql, params); return rows; }
async function one(sql, params = []) { return (await query(sql, params))[0]; }

async function ensureOrderSnapshotSchema() {
  if (snapshotSchemaPromise) return snapshotSchemaPromise;
  snapshotSchemaPromise = (async () => {
    const conn = await db().getConnection();
    let locked = false;
    try {
      const [lockRows] = await conn.query("SELECT GET_LOCK('ugalde_order_snapshot_schema',10) acquired");
      locked = Number(lockRows[0]?.acquired) === 1;
      if (!locked) throw new Error('No fue posible bloquear la migración de pedidos');
      const [catalogTables] = await conn.query("SELECT TABLE_NAME AS nombre FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('tipos_invitacion','tipo_invitacion','tipo_pastel')");
      const catalogNames = new Set(catalogTables.map(table=>table.nombre));
      const previousCatalog = ['tipos_invitacion','tipo_invitacion'].filter(name=>catalogNames.has(name));
      if (previousCatalog.length===1 && !catalogNames.has('tipo_pastel')) {
        await conn.query('RENAME TABLE ?? TO tipo_pastel',[previousCatalog[0]]);
      }
      const [serviceColumns]=await conn.query('SHOW COLUMNS FROM `servicios_adicionales`');
      if(!new Set(serviceColumns.map(column=>column.Field)).has('descripcion'))await conn.query('ALTER TABLE `servicios_adicionales` ADD COLUMN `descripcion` TEXT NULL AFTER `precio`');
      const requiredColumns = {
        pedidos: {
          fecha_entrega: 'DATE NULL',
          hora_entrega: 'TIME NULL',
          diseno_imagen: 'LONGBLOB NULL',
          diseno_imagen_mime: 'VARCHAR(100) NULL',
          diseno_imagen_nombre: 'VARCHAR(255) NULL',
          cancelado: 'TINYINT(1) NOT NULL DEFAULT 0',
          fecha_cancelacion: 'DATETIME NULL',
          motivo_cancelacion: 'TEXT NULL',
          resolucion_anticipo: 'VARCHAR(30) NULL',
          monto_anticipo_cancelacion: 'DECIMAL(12,2) NOT NULL DEFAULT 0',
          cliente_nombre_snapshot: 'VARCHAR(255) NULL',
          cliente_email_snapshot: 'VARCHAR(255) NULL',
          cliente_telefono_snapshot: 'VARCHAR(80) NULL',
          invitacion_nombre_snapshot: 'VARCHAR(255) NULL',
          invitacion_descripcion_snapshot: 'TEXT NULL',
          invitacion_precio_snapshot: 'DECIMAL(12,2) NULL',
          fecha_liquidacion: 'DATE NULL',
          formulario_completado: 'TINYINT(1) NOT NULL DEFAULT 0',
          fecha_formulario_completado: 'DATETIME NULL',
          invitacion_entregada: 'TINYINT(1) NOT NULL DEFAULT 0',
          fecha_invitacion_entregada: 'DATETIME NULL',
          fecha_liquidado: 'DATETIME NULL',
          notas: 'TEXT NULL',
          cortesia: 'TINYINT(1) NOT NULL DEFAULT 0',
          descuento_id: 'INT UNSIGNED NULL',
          descuento_nombre_snapshot: 'VARCHAR(180) NULL',
          descuento_tipo_snapshot: 'VARCHAR(20) NULL',
          descuento_valor_snapshot: 'DECIMAL(12,2) NULL',
          descuento_monto_snapshot: 'DECIMAL(12,2) NOT NULL DEFAULT 0'
        },
        pedido_servicios: {
          servicio_nombre_snapshot: 'VARCHAR(255) NULL',
          servicio_precio_snapshot: 'DECIMAL(12,2) NULL',
          servicio_descripcion_snapshot: 'TEXT NULL'
        }
      };
      for (const [table, definitions] of Object.entries(requiredColumns)) {
        const [columns] = await conn.query(`SHOW COLUMNS FROM \`${table}\``);
        const existing = new Set(columns.map(column => column.Field));
        for (const [column, definition] of Object.entries(definitions)) {
          if (!existing.has(column)) await conn.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${column}\` ${definition}`);
        }
      }
      const [deadlineColumns] = await conn.query("SHOW COLUMNS FROM pedidos LIKE 'fecha_liquidacion'");
      if (deadlineColumns[0]?.Type === 'date') await conn.query('ALTER TABLE pedidos MODIFY fecha_liquidacion DATETIME NULL');
      const [clientEmailColumns] = await conn.query("SHOW COLUMNS FROM `clientes` LIKE 'email'");
      if (clientEmailColumns[0]?.Null !== 'YES') await conn.query('ALTER TABLE `clientes` MODIFY `email` VARCHAR(100) NULL');
      await conn.query(`UPDATE clientes c
        SET c.email=(SELECT p.cliente_email_snapshot FROM pedidos p
          WHERE p.cliente_id=c.id AND p.cliente_email_snapshot IS NOT NULL
            AND UPPER(TRIM(p.cliente_email_snapshot)) NOT IN ('NA@NA','NA@NA.COM')
          ORDER BY p.id DESC LIMIT 1)
        WHERE c.email IS NULL AND EXISTS(SELECT 1 FROM pedidos p
          WHERE p.cliente_id=c.id AND p.cliente_email_snapshot IS NOT NULL
            AND UPPER(TRIM(p.cliente_email_snapshot)) NOT IN ('NA@NA','NA@NA.COM'))`);
      await conn.query("UPDATE `clientes` SET `email`=NULL WHERE UPPER(TRIM(`email`)) IN ('NA@NA','NA@NA.COM')");
      await conn.query(`UPDATE pedidos p
        LEFT JOIN clientes c ON c.id=p.cliente_id
        LEFT JOIN tipo_pastel t ON t.id=p.tipo_id
        SET p.cliente_nombre_snapshot=COALESCE(p.cliente_nombre_snapshot,c.nombre),
            p.cliente_email_snapshot=COALESCE(p.cliente_email_snapshot,c.email),
            p.cliente_telefono_snapshot=COALESCE(p.cliente_telefono_snapshot,c.telefono),
            p.invitacion_nombre_snapshot=COALESCE(p.invitacion_nombre_snapshot,t.nombre),
            p.invitacion_descripcion_snapshot=COALESCE(p.invitacion_descripcion_snapshot,t.caracteristicas),
            p.invitacion_precio_snapshot=COALESCE(p.invitacion_precio_snapshot,t.precio_base)
        WHERE p.cliente_nombre_snapshot IS NULL OR p.invitacion_nombre_snapshot IS NULL`);
      await conn.query(`UPDATE pedido_servicios ps
        LEFT JOIN servicios_adicionales s ON s.id=ps.servicio_id
        SET ps.servicio_nombre_snapshot=COALESCE(ps.servicio_nombre_snapshot,s.nombre),
            ps.servicio_precio_snapshot=COALESCE(ps.servicio_precio_snapshot,s.precio),
            ps.servicio_descripcion_snapshot=COALESCE(ps.servicio_descripcion_snapshot,s.descripcion)
        WHERE ps.servicio_nombre_snapshot IS NULL OR ps.servicio_descripcion_snapshot IS NULL`);
      await conn.query(`UPDATE pedidos
        SET fecha_entrega=fecha_evento
        WHERE fecha_entrega IS NULL AND fecha_evento IS NOT NULL`);
      await conn.query(`UPDATE pedidos
        SET hora_entrega=MAKETIME(GREATEST(HOUR(hora_evento)-2,0),MINUTE(hora_evento),0)
        WHERE hora_entrega IS NULL AND hora_evento IS NOT NULL`);
      await conn.query(`UPDATE pedidos
        SET fecha_liquidacion=TIMESTAMP(fecha_evento,SEC_TO_TIME(GREATEST(0,COALESCE(TIME_TO_SEC(hora_evento),0)-7200)))
        WHERE fecha_liquidacion IS NULL AND fecha_evento IS NOT NULL`);
      await conn.query(`UPDATE pedidos p
        LEFT JOIN (SELECT pedido_id,SUM(monto) pagado,MAX(fecha_pago) ultimo_pago FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id
        SET p.fecha_liquidado=COALESCE(p.fecha_liquidado,x.ultimo_pago)
        WHERE COALESCE(x.pagado,0)>=p.precio_final AND p.precio_final>0 AND p.fecha_liquidado IS NULL`);
    } finally {
      if (locked) await conn.query("SELECT RELEASE_LOCK('ugalde_order_snapshot_schema')");
      conn.release();
    }
  })().catch(error => { snapshotSchemaPromise = undefined; throw error; });
  return snapshotSchemaPromise;
}

async function ensurePortalSchema() {
  if (portalSchemaPromise) return portalSchemaPromise;
  portalSchemaPromise=(async()=>{
    const conn=await db().getConnection(); let locked=false;
    try {
      const [lockRows]=await conn.query("SELECT GET_LOCK('ugalde_portal_schema',10) acquired");
      locked=Number(lockRows[0]?.acquired)===1;
      if(!locked)throw new Error('No fue posible bloquear la migración del portal');
      const [adminColumns]=await conn.query('SHOW COLUMNS FROM `administradores`');
      const existing=new Set(adminColumns.map(column=>column.Field));
      if (!existing.has('rol')) {
        await conn.query("ALTER TABLE administradores ADD COLUMN rol ENUM('administrador','manager','empleado') NULL");
      }
      await conn.query(`UPDATE administradores SET rol=CASE
        WHEN LOWER(username)='admin_principal' THEN 'administrador'
        WHEN LOWER(username) IN ('admin_valeria','admin_carolina') THEN 'manager'
        ELSE 'empleado' END WHERE rol IS NULL`);
      const [clientColumns] = await conn.query("SHOW COLUMNS FROM clientes LIKE 'apellidos'");
      if (!clientColumns.length) await conn.query("ALTER TABLE clientes ADD COLUMN apellidos VARCHAR(100) NULL");
      await conn.query(`CREATE TABLE IF NOT EXISTS cotizaciones (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        datos LONGTEXT NOT NULL,
        creada TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB`);
      if(!existing.has('activo'))await conn.query('ALTER TABLE `administradores` ADD COLUMN `activo` TINYINT(1) NOT NULL DEFAULT 1');
      if(!existing.has('fecha_actualizacion'))await conn.query('ALTER TABLE `administradores` ADD COLUMN `fecha_actualizacion` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP');
      const [serviceColumns]=await conn.query('SHOW COLUMNS FROM `servicios_adicionales`');
      if(!new Set(serviceColumns.map(column=>column.Field)).has('descripcion'))await conn.query('ALTER TABLE `servicios_adicionales` ADD COLUMN `descripcion` TEXT NULL AFTER `precio`');
      await conn.query(`CREATE TABLE IF NOT EXISTS gastos (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        concepto VARCHAR(180) NOT NULL,
        monto DECIMAL(12,2) NOT NULL,
        frecuencia ENUM('unica','mensual') NOT NULL DEFAULT 'unica',
        fecha_inicio DATE NOT NULL,
        fecha_fin DATE NULL,
        activo TINYINT(1) NOT NULL DEFAULT 1,
        creado_por VARCHAR(100) NULL,
        fecha_registro TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB`);
      await conn.query(`CREATE TABLE IF NOT EXISTS configuracion_portal (
        clave VARCHAR(80) NOT NULL PRIMARY KEY,
        valor TEXT NOT NULL,
        fecha_actualizacion TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
      ) ENGINE=InnoDB`);
      await conn.query(`INSERT IGNORE INTO configuracion_portal(clave,valor) VALUES('password_administrador','$2a$12$qiwkeemhfkJZ0Th33UqhN.enBA/JkbMsTOK5MNF7Hqz7CA2mMAeCa')`);
      const [principalMigration]=await conn.query("SELECT valor FROM configuracion_portal WHERE clave='migration_admin_principal_20260817'");
      if(!principalMigration.length){
        const principalPasswordHash='$2a$12$qiwkeemhfkJZ0Th33UqhN.enBA/JkbMsTOK5MNF7Hqz7CA2mMAeCa';
        await conn.beginTransaction();
        try{
          const [carolinaRows]=await conn.query("SELECT id FROM administradores WHERE BINARY username='Admin_carolina' LIMIT 1");
          if(carolinaRows[0])await conn.query("UPDATE administradores SET username='Admin_Carolina' WHERE id=?",[carolinaRows[0].id]);
          const [principalRows]=await conn.query("SELECT id FROM administradores WHERE BINARY username='Admin_principal' LIMIT 1");
          if(principalRows[0])await conn.query('UPDATE administradores SET password=?,activo=1 WHERE id=?',[principalPasswordHash,principalRows[0].id]);
          else await conn.query("INSERT INTO administradores(username,password,activo) VALUES('Admin_principal',?,1)",[principalPasswordHash]);
          await conn.query("INSERT INTO configuracion_portal(clave,valor) VALUES('migration_admin_principal_20260817','completed')");
          await conn.commit();
        }catch(error){await conn.rollback();throw error;}
      }
      const [notificationOrderColumn]=await conn.query("SHOW COLUMNS FROM `notificaciones` LIKE 'pedido_id'");
      const initialAccounts = [
        ['Admin_principal','administrador',process.env.PORTAL_INITIAL_PRINCIPAL_PASSWORD],
        ['Admin_Valeria','manager',process.env.PORTAL_INITIAL_VALERIA_PASSWORD],
        ['Admin_Carolina','manager',process.env.PORTAL_INITIAL_CAROLINA_PASSWORD]
      ];
      const [seeded] = await conn.query("SELECT clave FROM configuracion_portal WHERE clave='migration_portal_roles_credentials_v1'");
      if (!seeded.length && initialAccounts.every(([, , password])=>password?.length>=8)) {
        await conn.beginTransaction();
        try {
          for (const [username,role,password] of initialAccounts) {
            const hash = await bcrypt.hash(password,12);
            await conn.execute(`INSERT INTO administradores(username,password,activo,rol) VALUES(?,?,1,?)
              ON DUPLICATE KEY UPDATE username=VALUES(username),password=VALUES(password),activo=1,rol=VALUES(rol)`,[username,hash,role]);
          }
          await conn.query("INSERT INTO configuracion_portal(clave,valor) VALUES('migration_portal_roles_credentials_v1','completed')");
          await conn.commit();
        } catch (error) {
          await conn.rollback();
          throw error;
        }
      }
      await conn.query("UPDATE administradores SET rol='administrador' WHERE rol IS NULL AND LOWER(username)='admin_principal'");
      if(!notificationOrderColumn.length)await conn.query("ALTER TABLE `notificaciones` ADD COLUMN `pedido_id` INT UNSIGNED NULL AFTER `id`, ADD COLUMN `tipo` VARCHAR(40) NULL AFTER `pedido_id`");
      const [notificationOrderIndex]=await conn.query("SHOW INDEX FROM `notificaciones` WHERE Key_name='uq_notificaciones_pedido_tipo'");
      if(!notificationOrderIndex.length)await conn.query("ALTER TABLE `notificaciones` ADD UNIQUE INDEX `uq_notificaciones_pedido_tipo` (`pedido_id`,`tipo`)");
      const [expenseOrder] = await conn.query("SHOW COLUMNS FROM gastos LIKE 'pedido_id'");
      if (!expenseOrder.length) await conn.query('ALTER TABLE gastos ADD COLUMN pedido_id INT UNSIGNED NULL, ADD INDEX idx_gastos_pedido (pedido_id)');
      const [expenseFrequency]=await conn.query("SHOW COLUMNS FROM `gastos` LIKE 'frecuencia'");
      if(!String(expenseFrequency[0]?.Type||'').includes("'anual'"))await conn.query("ALTER TABLE `gastos` MODIFY `frecuencia` ENUM('unica','mensual','anual') NOT NULL DEFAULT 'unica'");
      await conn.query(`CREATE TABLE IF NOT EXISTS descuentos (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        nombre VARCHAR(180) NOT NULL,
        tipo ENUM('porcentaje','fijo') NOT NULL DEFAULT 'porcentaje',
        valor DECIMAL(12,2) NOT NULL,
        descripcion TEXT NULL,
        activo TINYINT(1) NOT NULL DEFAULT 1,
        fecha_registro TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY descuentos_nombre_unique (nombre)
      ) ENGINE=InnoDB`);
    } finally {
      if(locked)await conn.query("SELECT RELEASE_LOCK('ugalde_portal_schema')");
      conn.release();
    }
  })().catch(error=>{portalSchemaPromise=undefined;throw error});
  return portalSchemaPromise;
}

async function unread() {
  return Number((await one("SELECT COUNT(id) total FROM notificaciones WHERE leida=0 AND tipo IN ('entrega','pago','pago_retrasado')"))?.total || 0);
}

const SECTION_DEFINITIONS={
  notificaciones:{label:'Notificaciones',path:'/admin/notificaciones.php'},
  dashboard:{label:'Dashboard',path:'/admin/'},
  clientes:{label:'Clientes',path:'/admin/clientes.php'},
  cotizaciones:{label:'Cotizaciones',path:'/admin/cotizaciones.php'},
  pedidos:{label:'Pedidos',path:'/admin/pedidos.php'},
  pagos:{label:'Pagos',path:'/admin/pagos.php'},
  invitaciones:{label:'Pasteles &amp; Postres',path:'/admin/invitaciones.php'},
  descuentos:{label:'Descuentos',path:'/admin/descuentos.php'},
  finanzas:{label:'Finanzas',path:'/admin/finanzas.php'},
  administracion:{label:'Administración',path:'/admin/administracion.php'}
};
function sectionForPage(page) {
  if(!page)return 'dashboard';
  if(page.includes('notificacion')||page==='marcar_leidas.php')return 'notificaciones';
  if(page==='cotizaciones.php')return 'cotizaciones';
  if(page.includes('cliente'))return 'clientes';
  if(page.includes('pedido'))return 'pedidos';
  if(page.includes('pago'))return 'pagos';
  if(page.includes('invitacion'))return 'invitaciones';
  if(page.includes('descuento'))return 'descuentos';
  if(page.includes('finanza'))return 'finanzas';
  if(page.includes('administracion'))return 'administracion';
  return null;
}
function canAccess(role, section) {
  if (!Object.hasOwn(SECTION_DEFINITIONS, section)) return false;
  if (role === 'administrador') return true;
  if (role === 'manager') return !['finanzas','administracion'].includes(section);
  return ['notificaciones','dashboard','clientes','pedidos','pagos'].includes(section);
}

function layout(title, content, admin = false, unreadCount = 0) {
  const nav = admin
    ? `<aside id="admin-sidebar" class="app-header"><a class="admin-brand" href="/admin/"><img src="/img/sello-etiqueta-frambuesa.png" alt="Logo Dulce Capricho"><span><strong>DULCE CAPRICHO</strong><small>PORTAL ADMINISTRATIVO</small></span></a><nav class="nav-tabs" aria-label="Secciones administrativas">${Object.entries(SECTION_DEFINITIONS).filter(([key])=>canAccess(accessContext.getStore(),key)).map(([key,section])=>`<a href="${section.path}" class="tab-link" data-section="${key==='dashboard'?'resumen':key}">${section.label}${key==='notificaciones'&&unreadCount?` <span class="notification-badge">${unreadCount}</span>`:''}</a>`).join('')}<a href="/admin/logout.php" class="tab-link btn-logout">Cerrar sesión</a></nav></aside><button type="button" class="sidebar-toggle" aria-controls="admin-sidebar" aria-label="Cerrar menú" aria-expanded="true"><span class="hamburger-icon" aria-hidden="true"><i></i><i></i><i></i></span></button>`
    : `<header class="login-header"><img src="/img/dulce-capricho-horizontal-pasteleria.png" alt="Dulce Capricho Pastelería"><p>PORTAL ADMINISTRATIVO</p></header>`;
  const sidebarInit = admin ? `<script>try{const saved=localStorage.getItem('ugalde_sidebar');if(saved==='closed'||(!saved&&matchMedia('(max-width:900px)').matches))document.documentElement.classList.add('sidebar-collapsed')}catch{}</script><script src="/editable-tables.js" defer></script>` : '';
  const activeScript = admin ? `<script>(()=>{const p=location.pathname;let s='resumen';if(p.includes('cotizacion'))s='cotizaciones';else if(p.includes('cliente'))s='clientes';else if(p.includes('pago'))s='pagos';else if(p.includes('pedido'))s='pedidos';else if(p.includes('invitacion'))s='invitaciones';else if(p.includes('descuento'))s='descuentos';else if(p.includes('notificacion'))s='notificaciones';else if(p.includes('finanza'))s='finanzas';else if(p.includes('administracion'))s='administracion';const a=document.querySelector('[data-section="'+s+'"]');if(a){a.classList.add('active');a.setAttribute('aria-current','page')}const root=document.documentElement,toggle=document.querySelector('.sidebar-toggle');const sync=()=>{const closed=root.classList.contains('sidebar-collapsed');toggle.setAttribute('aria-expanded',String(!closed));toggle.setAttribute('aria-label',closed?'Abrir menú':'Cerrar menú')};toggle?.addEventListener('click',()=>{root.classList.toggle('sidebar-collapsed');try{localStorage.setItem('ugalde_sidebar',root.classList.contains('sidebar-collapsed')?'closed':'open')}catch{}sync()});sync()})();</script>` : '';
  return `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${SITE_TITLE}</title><meta name="description" content="${SITE_DESCRIPTION}"><meta property="og:type" content="website"><meta property="og:locale" content="es_MX"><meta property="og:site_name" content="Dulce Capricho"><meta property="og:title" content="${SITE_TITLE}"><meta property="og:description" content="${SITE_DESCRIPTION}"><meta property="og:url" content="${SITE_URL}"><meta property="og:image" content="${SOCIAL_IMAGE_URL}"><meta property="og:image:url" content="${SOCIAL_IMAGE_URL}"><meta property="og:image:secure_url" content="${SOCIAL_IMAGE_URL}"><meta property="og:image:type" content="image/png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="1200"><meta property="og:image:alt" content="Dulce Capricho | Portal Administrativo"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${SITE_TITLE}"><meta name="twitter:description" content="${SITE_DESCRIPTION}"><meta name="twitter:image" content="${SOCIAL_IMAGE_URL}"><meta name="twitter:image:alt" content="Dulce Capricho | Portal Administrativo"><link rel="icon" type="image/x-icon" href="/img/favicon.ico"><link rel="apple-touch-icon" href="/img/sello-etiqueta-frambuesa.png">${sidebarInit}<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&family=Playfair+Display:wght@500;600&display=swap" rel="stylesheet"><link rel="stylesheet" href="/styles.css?v=usuario-compacto"></head><body class="${admin ? 'admin-shell' : ''}">${nav}<main class="${admin ? 'app-content' : 'login-content'}">${content}</main><footer class="admin-footer"><p>© ${new Date().getFullYear()} Dulce Capricho · Acceso privado.</p></footer>${activeScript}<script>document.querySelectorAll('.success-banner,.error-banner').forEach(notice=>{const button=document.createElement('button');button.type='button';button.className='btn btn-secondary';button.textContent='Aceptar';button.addEventListener('click',()=>notice.remove());notice.append(' ',button);setTimeout(()=>notice.remove(),60000)})</script></body></html>`;
}

function requireAdmin(req, res) {
  const current = session(req);
  if (!current?.user) { redirect(res, '/admin/login.php'); return null; }
  return current;
}

function passwordField(name,label,autocomplete='new-password') {
  const requirements = autocomplete==='new-password';
  return `<div class="password-field"><label>${label}<span class="password-input"><input name="${name}" type="password" autocomplete="${autocomplete}" required ${requirements?'minlength="8" oninput="checkPortalPassword(this)"':''}><button type="button" class="password-eye" aria-label="Mostrar contraseña" aria-pressed="false" onclick="const p=this.previousElementSibling;const visible=p.type==='password';p.type=visible?'text':'password';this.setAttribute('aria-pressed',visible);this.setAttribute('aria-label',visible?'Ocultar contraseña':'Mostrar contraseña')"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z"/><circle cx="12" cy="12" r="2.5"/><path class="eye-slash" d="m3 3 18 18"/></svg></button></span></label>${requirements?'<ul class="password-rules"><li>Al menos 8 caracteres</li><li>Una mayúscula</li><li>Una minúscula</li><li>Un carácter especial</li></ul>':''}</div>`;
}

function passwordRulesScript() {
  return `<script>function checkPortalPassword(input){const value=input.value,checks=[value.length>=8,/\\p{Lu}/u.test(value),/\\p{Ll}/u.test(value),/[^\\p{L}\\p{N}\\s]/u.test(value)];input.closest('.password-field').querySelectorAll('li').forEach((item,index)=>item.classList.toggle('met',checks[index]));input.setCustomValidity(checks.every(Boolean)?'':'Completa los requisitos de contraseña.');const submit=input.form.querySelector('button[type=submit],button.btn-primary');if(submit)submit.disabled=!checks.every(Boolean)}document.querySelectorAll('[oninput="checkPortalPassword(this)"]').forEach(checkPortalPassword);</script>`;
}

async function login(req, res) {
  let error = '';
  if (req.method === 'POST') {
    const form = await formBody(req);
    const user = await one('SELECT password,activo FROM administradores WHERE username=?', [form.get('username')]);
    const password = form.get('password') || '';
    const valid = user && Number(user.activo)!==0 && await passwordMatches(password,user.password);
    if (valid) return redirect(res, '/admin/', { 'Set-Cookie':sessionCookie(form.get('username')) });
    error = 'Usuario o contraseña incorrectos.';
  }
  html(res, layout('Acceso administrativo', `<div class="login-container"><div class="card login-card"><p class="eyebrow">ACCESO PRIVADO</p><h2>DULCE CAPRICHO</h2><p class="login-copy">Ingresa tus credenciales para acceder.</p>${error ? `<p class="error">${error}</p>` : ''}<form method="POST"><label>Usuario<input name="username" placeholder="Tu usuario" autocomplete="username" required></label>${passwordField('password','Contraseña','current-password')}<button class="btn btn-primary">Iniciar sesión</button></form></div></div>`));
}

async function verifyCurrentPassword(username,password) {
  const user=await one('SELECT password,activo FROM administradores WHERE username=?',[username]);
  return Boolean(user&&Number(user.activo)!==0&&await passwordMatches(password,user.password));
}

async function administrationPage(req,res,url,current) {
  const roles = {administrador:'Administrador',manager:'Manager',empleado:'Empleado'};
  const passwordAllowed = value => value.length>=8 && Buffer.byteLength(value)<=72 && /\p{Lu}/u.test(value) && /\p{Ll}/u.test(value) && /[^\p{L}\p{N}\s]/u.test(value);
  let error = '';
  if (req.method==='POST') {
    const form=await formBody(req);
    const action=form.get('action'), username=String(form.get('username')||'').trim();
    const password=String(form.get('password')||''), role=form.get('role');
    const target=await one('SELECT id,username,rol,password FROM administradores WHERE username=?',[String(form.get('target')||'')]);
    const admin=await one("SELECT password FROM administradores WHERE username=? AND rol='administrador' AND activo=1",[current.user]);
    if (!admin || !await passwordMatches(String(form.get('admin_password')||''),admin.password)) error='La contraseña del administrador es incorrecta.';
    else if (action!=='create' && (!target || target.rol==='administrador')) error='No se puede modificar esa cuenta.';
    else if (['create','rename'].includes(action) && !/^[\p{L}\p{N}_.-]{1,100}$/u.test(username)) error='Nombre de usuario inválido.';
    else if (['create','role'].includes(action) && !['manager','empleado'].includes(role)) error='Rol inválido.';
    else if (['create','password'].includes(action) && !passwordAllowed(password)) error='Usa al menos 8 caracteres, una mayúscula, una minúscula y un carácter especial.';
    else if (action==='password' && password!==form.get('password_confirmation')) error='Las contraseñas deben coincidir.';
    else if (action==='password' && await passwordMatches(password,target.password)) error='La nueva contraseña debe ser distinta de la actual.';
    else if (action==='state' && !['1','0','delete'].includes(form.get('active'))) error='Estado inválido.';
    else if (action==='state' && form.get('active')==='delete' && form.get('confirmation')!==`Deseo eliminar el usuario ${target.username}`) error='Escribe exactamente la frase de confirmación.';
    else {
      try {
        if(action==='create') await query('INSERT INTO administradores(username,password,activo,rol) VALUES(?,?,1,?)',[username,await bcrypt.hash(password,12),role]);
        else if(action==='rename') await query("UPDATE administradores SET username=? WHERE id=? AND rol<>'administrador'",[username,target.id]);
        else if(action==='role') await query("UPDATE administradores SET rol=? WHERE id=? AND rol<>'administrador'",[role,target.id]);
        else if(action==='password') await query("UPDATE administradores SET password=? WHERE id=? AND rol<>'administrador'",[await bcrypt.hash(password,12),target.id]);
        else if(action==='state' && form.get('active')==='delete') await query("DELETE FROM administradores WHERE id=? AND rol<>'administrador'",[target.id]);
        else if(action==='state') await query("UPDATE administradores SET activo=? WHERE id=? AND rol<>'administrador'",[Number(form.get('active')),target.id]);
        else error='Acción inválida.';
        if(!error)return redirect(res,'/admin/administracion.php?guardado=1');
      } catch(err) {
        if(err.code!=='ER_DUP_ENTRY')throw err;
        error='Ya existe un usuario con ese nombre.';
      }
    }
  }
  const users=await query('SELECT username,activo,rol FROM administradores ORDER BY username');
  const roleOptions=selected=>['manager','empleado'].map(role=>`<option value="${role}" ${selected===role?'selected':''}>${roles[role]}</option>`).join('');
  const authorize=()=>passwordField('admin_password','Tu contraseña de administrador','current-password');
  const editor=(user,action,title,fields)=>`<section hidden data-user-panel="${action}"><div class="user-action-heading"><h3>${title}</h3></div><form method="POST"><input type="hidden" name="target" value="${esc(user.username)}"><input type="hidden" name="action" value="${action}">${fields}${authorize()}<div class="user-dialog-footer"><button class="btn receipt-primary">Guardar cambios</button><button type="button" class="btn btn-secondary" onclick="const form=this.form;form.reset();form.querySelectorAll('.password-field input[minlength]').forEach(checkPortalPassword);this.closest('dialog').querySelector('[data-user-back]').click()">Cancelar</button></div></form></section>`;
  const cards=users.map(user=>`<article class="portal-user-card"><div class="user-card-info"><h3><strong class="user-card-label">Usuario:</strong> ${esc(user.username)}</h3><p><span class="status paid">${roles[user.rol]||'Empleado'}</span> <span class="status ${user.activo?'paid':'pending'}">${user.activo?'Activo':'Desactivado'}</span></p></div>${user.rol==='administrador'?'':`<button class="btn receipt-primary" type="button" data-manage-user>Administrar usuario</button><dialog class="finance-expense-dialog user-dialog" aria-label="Administrar usuario"><header class="user-dialog-header"><div><h2>Administrar usuario</h2><p>${esc(user.username)} · ${roles[user.rol]} · ${user.activo?'Activo':'Desactivado'}</p></div><button type="button" class="user-close" data-close-user aria-label="Cerrar"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18"/></svg></button></header><div class="user-actions" data-user-options>${[['rename','Editar usuario'],['role','Editar rol del usuario'],['state','Editar estado'],['password','Crear nueva contraseña'],['delete','Eliminar usuario']].map(([key,label])=>`<button type="button" class="btn ${key==='delete'?'btn-danger':'btn-secondary'}" data-user-action="${key}">${label}</button>`).join('')}</div><button type="button" class="btn receipt-primary" data-user-back hidden><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m12 5-7 7 7 7M5 12h14"/></svg> Regresar</button>${[
    editor(user,'rename','Editar usuario',`<label>Nombre de usuario<input name="username" value="${esc(user.username)}" required></label>`),
    editor(user,'role','Editar rol del usuario',`<label>Rol<select name="role">${roleOptions(user.rol)}</select></label>`),
    editor(user,'state','Editar estado','<label>Estado<select name="active"><option value="1">Activar</option><option value="0">Desactivar</option></select></label>'),
    editor(user,'password','Crear nueva contraseña',passwordField('password','Nueva contraseña')+passwordField('password_confirmation','Confirmar contraseña','off')),
    `<section hidden data-user-panel="delete"><div class="user-action-heading"><h3>Eliminar usuario</h3></div><form method="POST"><input type="hidden" name="action" value="state"><input type="hidden" name="active" value="delete"><input type="hidden" name="target" value="${esc(user.username)}"><label>Escribe «Deseo eliminar el usuario ${esc(user.username)}»<input name="confirmation" required autocomplete="off"></label>${authorize()}<div class="user-dialog-footer"><button class="btn btn-danger">Eliminar</button><button type="button" class="btn btn-secondary" onclick="const form=this.form;form.reset();form.querySelectorAll('.password-field input[minlength]').forEach(checkPortalPassword);this.closest('dialog').querySelector('[data-user-back]').click()">Cancelar</button></div></form></section>`
  ].join('')}</dialog>`}</article>`).join('');
  const notice=error?`<p class="error-banner">${esc(error)}</p>`:url.searchParams.has('guardado')?'<p class="success-banner">Cambio guardado.</p>':'';
  html(res,layout('Administración',`<div class="page-heading split"><h1>Administración</h1><button type="button" class="btn btn-primary" aria-controls="register-user" aria-expanded="false" onclick="const panel=document.getElementById(\'register-user\');panel.hidden=!panel.hidden;this.setAttribute(\'aria-expanded\',String(!panel.hidden));if(!panel.hidden)panel.querySelector(\'[name=username]\').focus()">Registrar usuario</button></div>${notice}<section id="register-user" class="card" hidden><h2>Registrar usuario</h2><form method="POST" class="order-form compact"><input type="hidden" name="action" value="create"><label>Nombre de usuario<input name="username" required></label><label>Rol<select name="role">${roleOptions('empleado')}</select></label>${passwordField('password','Contraseña')}${authorize()}<button class="btn btn-primary">Crear usuario</button><button type="button" class="btn btn-secondary" onclick="this.form.reset();this.form.querySelectorAll(\'input[minlength]\').forEach(checkPortalPassword);const panel=this.closest(\'section\');panel.hidden=true;const trigger=document.querySelector(\'[aria-controls=register-user]\');trigger.setAttribute(\'aria-expanded\',\'false\');trigger.focus()">Cancelar</button></form></section><section class="card"><h2>Usuarios registrados</h2><div class="portal-users-grid">${cards}</div></section>${passwordRulesScript()}<script src="/user-dialogs.js?v=compacto" defer></script>`,true,await unread()));
}

async function syncReminders() {
  await query(`INSERT INTO notificaciones(pedido_id,tipo,mensaje,link)
    SELECT p.id,'entrega',CONCAT('Entrega próxima: ',COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)),' - ',p.nombre_evento,' (',DATE_FORMAT(p.fecha_entrega,'%d/%m/%Y'),')'),CONCAT('/admin/ver_pedido.php?id=',p.id)
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE p.entregado=0 AND p.cancelado=0 AND p.formulario_completado=1 AND p.invitacion_entregada=0
      AND p.fecha_entrega BETWEEN CURDATE() AND DATE_ADD(CURDATE(),INTERVAL 3 DAY)
      AND NOT EXISTS(SELECT 1 FROM notificaciones n WHERE n.pedido_id=p.id AND n.tipo='entrega')`);
  await query(`INSERT INTO notificaciones(pedido_id,tipo,mensaje,link)
    SELECT p.id,'pago_retrasado',CONCAT('Pago retrasado: ',COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)),' - ',p.nombre_evento,' (debió liquidarse ',DATE_FORMAT(p.fecha_liquidacion,'%d/%m/%Y'),')'),CONCAT('/admin/historial_pagos.php?id=',p.id)
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    LEFT JOIN (SELECT pedido_id,SUM(monto) pagado FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id
    WHERE p.entregado=0 AND p.cancelado=0 AND p.invitacion_entregada=1 AND p.fecha_liquidacion IS NOT NULL AND DATE_SUB(UTC_TIMESTAMP(),INTERVAL 6 HOUR)>p.fecha_liquidacion
      AND COALESCE(x.pagado,0)<p.precio_final
      AND NOT EXISTS(SELECT 1 FROM notificaciones n WHERE n.pedido_id=p.id AND n.tipo='pago_retrasado')`);
}

function calendar(month, items, dateField, today) {
  const [year, monthNumber] = month.split('-').map(Number);
  const first = new Date(year, monthNumber - 1, 1);
  const lastDay = new Date(year, monthNumber, 0).getDate();
  const offset = (first.getDay() + 6) % 7;
  const byDay = new Map();
  for (const item of items) {
    const date = sqlDate(item[dateField]);
    if (!date.startsWith(month)) continue;
    const day = Number(date.slice(8,10));
    if (!byDay.has(day)) byDay.set(day, []);
    byDay.get(day).push(item);
  }
  const cells = [];
  for (let i=0;i<offset;i++) cells.push('<div class="calendar-day muted"></div>');
  for (let day=1;day<=lastDay;day++) {
    const events = (byDay.get(day) || []).map(item => `<a class="calendar-event ${item.kind || ''}" href="${esc(item.link || `/admin/ver_pedido.php?id=${item.id}`)}"><b>${esc(item.cliente_nombre)}</b><span>${esc(item.nombre_evento || 'Evento')}</span></a>`).join('');
    const dateValue = `${month}-${String(day).padStart(2,'0')}`;
    cells.push(`<div class="calendar-day${dateValue === today ? ' today' : ''}"><time datetime="${dateValue}">${day}</time>${events}</div>`);
  }
  while (cells.length % 7) cells.push('<div class="calendar-day muted"></div>');
  return `<div class="calendar"><div class="calendar-week"><span>Lun</span><span>Mar</span><span>Mié</span><span>Jue</span><span>Vie</span><span>Sáb</span><span>Dom</span></div><div class="calendar-grid">${cells.join('')}</div></div>`;
}

function monthShift(month, amount) {
  const [year, number] = month.split('-').map(Number);
  const date = new Date(year, number - 1 + amount, 1);
  return `${date.getFullYear()}-${String(date.getMonth()+1).padStart(2,'0')}`;
}

function mobileAgenda(month,items) {
  const labels={delivery:'Pendiente por entregar',payment:'Pendiente por liquidar',liquidated:'Pedido liquidado',cancelled:'Pedido cancelado'};
  const rows=items.filter(item=>sqlDate(item.calendar_date).startsWith(month)).sort((a,b)=>sqlDate(a.calendar_date).localeCompare(sqlDate(b.calendar_date)));
  if(!rows.length)return '<div class="mobile-agenda"><p class="empty-state">No hay pedidos programados en este mes.</p></div>';
  return `<div class="mobile-agenda">${rows.map(item=>`<a class="mobile-agenda-item ${item.kind||''}" href="${esc(item.link||`/admin/ver_pedido.php?id=${item.id}`)}"><time datetime="${sqlDate(item.calendar_date)}"><b>${new Date(`${sqlDate(item.calendar_date)}T12:00:00`).toLocaleDateString('es-MX',{day:'2-digit',month:'short'})}</b><span>${new Date(`${sqlDate(item.calendar_date)}T12:00:00`).toLocaleDateString('es-MX',{weekday:'short'})}</span></time><div><small>${esc(labels[item.kind]||'Pedido')}</small><strong>${esc(item.cliente_nombre)}</strong><span>${esc(item.nombre_evento||'Evento')}</span></div><i aria-hidden="true">›</i></a>`).join('')}</div>`;
}

async function dashboard(res, url) {
  await syncReminders();
  const todayParts = new Intl.DateTimeFormat('en-CA',{timeZone:'America/Mexico_City',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());
  const todayValues = Object.fromEntries(todayParts.map(part => [part.type,part.value]));
  const today = `${todayValues.year}-${todayValues.month}-${todayValues.day}`;
  const currentMonth = today.slice(0,7);
  const requested = url.searchParams.get('mes');
  const month = /^\d{4}-\d{2}$/.test(requested || '') ? requested : currentMonth;
  const pendingForm = await query(`SELECT p.id,p.nombre_evento,DATE_SUB(p.fecha_entrega,INTERVAL 7 DAY) calendar_date,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,'form' kind,CONCAT('/admin/ver_pedido.php?id=',p.id,'&task=form') link
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE p.entregado=0 AND p.cancelado=0 AND p.formulario_completado=0 AND p.fecha_entrega IS NOT NULL ORDER BY p.fecha_entrega`);
  const pendingDelivery = await query(`SELECT p.id,p.nombre_evento,p.fecha_entrega calendar_date,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,'delivery' kind,CONCAT('/admin/ver_pedido.php?id=',p.id,'&task=delivery') link
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE p.entregado=0 AND p.cancelado=0 AND p.formulario_completado=1 AND p.invitacion_entregada=0 AND p.fecha_entrega IS NOT NULL ORDER BY p.fecha_entrega`);
  const pendingPayment = await query(`SELECT p.id,p.nombre_evento,p.fecha_liquidacion calendar_date,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,'payment' kind,CONCAT('/admin/historial_pagos.php?id=',p.id) link
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    LEFT JOIN (SELECT pedido_id,SUM(monto) pagado FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id
    WHERE p.entregado=0 AND p.cancelado=0 AND p.invitacion_entregada=1 AND p.fecha_liquidacion IS NOT NULL AND COALESCE(x.pagado,0)<p.precio_final ORDER BY p.fecha_liquidacion`);
  const liquidatedOrders = await query(`SELECT p.id,p.nombre_evento,DATE(COALESCE(p.fecha_liquidado,p.fecha_liquidacion)) calendar_date,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,'liquidated' kind,CONCAT('/admin/historial_pagos.php?id=',p.id) link
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    LEFT JOIN (SELECT pedido_id,SUM(monto) pagado FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id
    WHERE p.cancelado=0 AND p.invitacion_entregada=1 AND COALESCE(x.pagado,0)>=p.precio_final AND COALESCE(p.fecha_liquidado,p.fecha_liquidacion) IS NOT NULL ORDER BY COALESCE(p.fecha_liquidado,p.fecha_liquidacion)`);
  const cancelledOrders = await query(`SELECT p.id,p.nombre_evento,DATE(p.fecha_cancelacion) calendar_date,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,'cancelled' kind,CONCAT('/admin/ver_pedido.php?id=',p.id) link
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE p.cancelado=1 AND p.fecha_cancelacion IS NOT NULL ORDER BY p.fecha_cancelacion`);
  const monthLabel = new Date(`${month}-15T12:00:00`).toLocaleDateString('es-MX',{month:'long',year:'numeric'});
  const calendarItems = [...pendingDelivery,...pendingPayment,...liquidatedOrders,...cancelledOrders];
  const content = `<section class="dashboard-heading"><p class="eyebrow">RESUMEN GENERAL</p><h1>Calendario administrativo</h1><p>Selecciona una tarea para consultar al cliente y completar la siguiente etapa del pedido.</p></section><section class="calendar-section"><h2 class="calendar-month-label">${esc(monthLabel)}</h2><div class="month-nav"><a class="btn btn-secondary" href="?mes=${monthShift(month,-1)}">Mes anterior</a><a class="btn btn-primary btn-today" href="?mes=${currentMonth}">DÍA &amp; MES ACTUAL</a><a class="btn btn-secondary" href="?mes=${monthShift(month,1)}">Mes siguiente</a></div><div class="calendar-legends"><div class="section-title"><span class="legend delivery"></span><h2>PEDIDO PENDIENTE POR ENTREGAR</h2></div><div class="section-title"><span class="legend payment"></span><h2>PEDIDO PENDIENTE A LIQUIDAR</h2></div><div class="section-title"><span class="legend liquidated"></span><h2>PEDIDO LIQUIDADO</h2></div><div class="section-title"><span class="legend cancelled"></span><h2>PEDIDO CANCELADO</h2></div></div>${calendar(month,calendarItems,'calendar_date',today)}${mobileAgenda(month,calendarItems)}</section>`;
  html(res, layout('Resumen administrativo', content, true, await unread()));
}

async function quotesPage(req,res,url) {
  const fields = [
    ['cliente','Nombre o Nombres del cliente','text'], ['apellidos','Apellidos','text'], ['telefono','Número de teléfono','tel'],
    ['email','Correo electrónico (opcional)','email'], ['evento','Evento','text'],
    ['fecha_evento','Fecha del evento','date'], ['hora_evento','Hora del evento','time'],
    ['entrega','Fecha y hora de entrega','datetime-local'], ['liquidacion','Hora de liquidación','time'],
    ['producto','Pastel o postre','text'], ['descripcion','Descripción del pedido','textarea'],
    ['adicionales','Servicios adicionales','textarea'], ['descuento','Descuento (MXN)','number'],
    ['notas','Notas del pedido','textarea'], ['total','Costo total (MXN)','number']
  ];
  const optional = new Set(['email','descripcion','adicionales','descuento','notas']);
  const products = await query('SELECT id,nombre,precio_base,caracteristicas FROM tipo_pastel ORDER BY nombre');
  const services = await query('SELECT id,nombre,precio FROM servicios_adicionales ORDER BY nombre');
  const discounts = await query('SELECT id,nombre,tipo,valor FROM descuentos WHERE activo=1 ORDER BY nombre');
  const editId = Number(url.searchParams.get('editar'));
  const editing = editId ? await one("SELECT datos FROM cotizaciones WHERE id=? AND JSON_EXTRACT(datos,'$.pedido_id') IS NULL",[editId]) : null;
  const draft = editing ? JSON.parse(editing.datos) : {};
  let error = '';
  if (req.method === 'POST') {
    const form = await formBody(req);
    if (form.get('action')==='eliminar') {
      await query("DELETE FROM cotizaciones WHERE id=? AND JSON_EXTRACT(datos,'$.pedido_id') IS NULL",[Number(form.get('id'))]);
      return redirect(res,'/admin/cotizaciones.php');
    }
    if (form.get('action')==='contratar') {
      const conn = await db().getConnection();
      const id = Number(form.get('id'));
      try {
        await conn.beginTransaction();
        const [[quote]] = await conn.execute('SELECT datos,NOW()>=DATE_ADD(creada,INTERVAL 7 DAY) vencida FROM cotizaciones WHERE id=? FOR UPDATE',[id]);
        const data = quote && JSON.parse(quote.datos);
        if (!data || quote.vencida || !data.catalogo || !data.apellidos) {
          await conn.rollback();
          return redirect(res,'/admin/cotizaciones.php?error=vigencia');
        }
        if (data.pedido_id) {
          await conn.rollback();
          return redirect(res,`/admin/ver_pedido.php?id=${data.pedido_id}`);
        }
        const email = data.email || null;
        const [[client]] = await conn.execute('SELECT id FROM clientes WHERE nombre=? AND apellidos=? AND telefono=? AND email <=> ? LIMIT 1',[data.cliente,data.apellidos,data.telefono,email]);
        const clientId = client?.id || (await conn.execute('INSERT INTO clientes(nombre,apellidos,telefono,email) VALUES(?,?,?,?)',[data.cliente,data.apellidos,data.telefono,email]))[0].insertId;
        const delivery = deliveryParts(data.entrega,data.fecha_evento,data.hora_evento);
        const photo = orderDesignImage({get:key=>key==='diseno_imagen_data'?data.diseno:null});
        const [order] = await conn.execute(`INSERT INTO pedidos
          (cliente_id,tipo_id,nombre_evento,fecha_evento,hora_evento,fecha_entrega,hora_entrega,fecha_liquidacion,precio_final,
          cliente_nombre_snapshot,cliente_email_snapshot,cliente_telefono_snapshot,invitacion_nombre_snapshot,
          invitacion_descripcion_snapshot,invitacion_precio_snapshot,notas,cortesia,descuento_id,descuento_nombre_snapshot,
          descuento_tipo_snapshot,descuento_valor_snapshot,descuento_monto_snapshot,diseno_imagen,diseno_imagen_mime,diseno_imagen_nombre)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
          [clientId,data.catalogo.id,data.evento,data.fecha_evento,data.hora_evento,delivery.date,delivery.time,data.liquidacion,data.total,
          data.cliente+' '+data.apellidos,email,data.telefono,data.producto,data.descripcion,data.catalogo.precio_base,data.notas||null,
          Number(data.cortesia),data.promocion?.id||null,data.promocion?.nombre||null,data.promocion?.tipo||null,data.promocion?.valor||null,
          Number(data.descuento),photo?.data||null,photo?.mime||null,photo?.name||null]);
        for (const service of data.servicios) {
          await conn.execute('INSERT INTO pedido_servicios(pedido_id,servicio_id,servicio_nombre_snapshot,servicio_precio_snapshot) VALUES(?,?,?,?)',[order.insertId,service.id,service.nombre,service.precio]);
        }
        data.pedido_id = order.insertId;
        await conn.execute('UPDATE cotizaciones SET datos=? WHERE id=?',[JSON.stringify(data),id]);
        await conn.commit();
        return redirect(res,`/admin/ver_pedido.php?id=${order.insertId}`);
      } catch (error) {
        await conn.rollback();
        throw error;
      } finally {
        conn.release();
      }
    }
    const data = Object.fromEntries(fields.map(([key])=>[key,String(form.get(key)||'').trim()]));
    if(form.get('sin_email')==='1') data.email='';
    const validEmail=form.get('sin_email')==='1'||/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.email);
    data.cortesia = form.get('cortesia') === '1';
    const product = products.find(item=>item.nombre===data.producto);
    const selectedServices = [...new Set(form.getAll('servicio'))].map(id=>services.find(item=>String(item.id)===id)).filter(Boolean);
    const discount = discounts.find(item=>String(item.id)===form.get('descuento_id'));
    data.adicionales = selectedServices.map(item=>item.nombre).join(', ');
    data.descuento = String(discountAmountForPackage(discount,product?.precio_base));
    data.total = (data.cortesia ? 0 : Number(product?.precio_base||0)-Number(data.descuento)+selectedServices.reduce((sum,item)=>sum+Number(item.precio),0)).toFixed(2);
    data.liquidacion = liquidationDeadline(data.fecha_evento,data.hora_evento) || '';
    data.catalogo = product;
    data.promocion = data.cortesia ? null : discount;
    data.servicios = data.cortesia ? [] : selectedServices;
    const design = String(form.get('diseno_imagen_data')||'');
    if (!validEmail || !product || data.cliente.length>100 || data.apellidos.length>100 || data.telefono.length>20 || data.email.length>100 || data.evento.length>150 || fields.some(([key])=>data[key].length>4000 || (!optional.has(key) && !data[key])) ||
        !/^\d{1,9}(\.\d{1,2})?$/.test(data.total) ||
        (data.descuento && !/^\d{1,9}(\.\d{1,2})?$/.test(data.descuento)) ||
        (design && (design.length>4200000 || !/^data:image\/(?:png|jpeg|webp|gif|avif);base64,[A-Za-z0-9+/=]+$/.test(design)))) {
      error = 'Revisa los datos de la cotización y el formato de la imagen.';
    } else {
      data.diseno = design;
      if (editId) {
        if (!editing) return redirect(res,'/admin/cotizaciones.php?error=edicion');
        data.diseno ||= draft.diseno || '';
        await query("UPDATE cotizaciones SET datos=? WHERE id=? AND JSON_EXTRACT(datos,'$.pedido_id') IS NULL",[JSON.stringify(data),editId]);
      } else await query('INSERT INTO cotizaciones(datos) VALUES(?)',[JSON.stringify(data)]);
      return redirect(res,'/admin/cotizaciones.php?guardada=1');
    }
  }
  const id = Number(url.searchParams.get('id'));
  const selected = id ? await one('SELECT datos,DATE_ADD(creada,INTERVAL 7 DAY) vence, NOW()>=DATE_ADD(creada,INTERVAL 7 DAY) vencida FROM cotizaciones WHERE id=?',[id]) : null;
  const data = selected ? JSON.parse(selected.datos) : null;
  const quotes = await query(`SELECT id,JSON_EXTRACT(datos,'$.pedido_id') pedido_id,CONCAT_WS(' ',JSON_UNQUOTE(JSON_EXTRACT(datos,'$.cliente')),JSON_UNQUOTE(JSON_EXTRACT(datos,'$.apellidos'))) cliente,
    JSON_UNQUOTE(JSON_EXTRACT(datos,'$.producto')) producto,
    JSON_UNQUOTE(JSON_EXTRACT(datos,'$.total')) total FROM cotizaciones ORDER BY id DESC LIMIT 100`);
  const controls = fields.map(([key,label,type])=>key==='email'?`<div class="client-email-field quote-email"><label class="client-form-field"><span>Correo electrónico</span><input type="email" name="email" value="${esc(draft.email)}" placeholder="Correo electrónico" autocomplete="email"></label><label class="client-no-email"><input type="checkbox" name="sin_email" value="1" ${editing&&!draft.email?'checked':''}><span><b>Cliente sin correo electrónico</b><small>Podrás registrar el cliente únicamente con su teléfono.</small></span></label></div>`:`<label>${label}${key==='producto'
    ? `<input name="producto" list="quote-products" value="${esc(draft.producto)}" required><datalist id="quote-products">${products.map(item=>`<option value="${esc(item.nombre)}"></option>`).join('')}</datalist>`
    : key==='adicionales' ? `<input type="search" data-service-search placeholder="Buscar servicio"><div class="check-grid">${services.map(item=>`<label data-quote-service><input type="checkbox" name="servicio" value="${item.id}" data-price="${Number(item.precio)}" ${draft.servicios?.some(service=>service.id===item.id)?'checked':''}>${esc(item.nombre)}</label>`).join('')}</div>`
    : key==='descuento' ? `<input name="descuento_nombre" value="${esc(draft.promocion?.nombre)}" list="quote-discounts" placeholder="Buscar descuento"><datalist id="quote-discounts">${discounts.map(item=>`<option value="${esc(item.nombre)}" data-id="${item.id}" data-kind="${esc(item.tipo)}" data-value="${Number(item.valor)}"></option>`).join('')}</datalist><input type="hidden" name="descuento_id">`
    : key==='liquidacion' ? `<input name="liquidacion" type="time" readonly>` : key==='total' ? `<input name="${key}" readonly>` : type==='textarea'
    ? `<textarea name="${key}" maxlength="4000">${esc(draft[key])}</textarea>`
    : `<input name="${key}" value="${esc(draft[key])}" type="${type}" ${type==='number'?'min="0" step="0.01"':''} ${optional.has(key)?'':'required'}>`}</label>`);
  const control = key => controls[fields.findIndex(([name])=>name===key)];
  const group = (title,columns,body) => `<fieldset class="quote-group"><legend>${title}</legend><div class="quote-grid quote-grid-${columns}">${body}</div></fieldset>`;
  const base='/admin/cotizaciones.php';
  const actions=quote=>`<div class="quote-actions"><a class="btn btn-secondary" href="${base}?id=${quote.id}">Ver cotización</a>${quote.pedido_id?'':`<a class="btn btn-secondary" href="${base}?editar=${quote.id}">Editar</a><button type="button" class="btn btn-danger" data-delete-quote="${quote.id}">Eliminar</button>`}</div>`;
  const rows=quotes.map(quote=>`<article class="order-card"><div><h3>${esc(quote.cliente)}</h3><p>${esc(quote.producto)}</p></div><strong>${money(quote.total)}</strong>${actions(quote)}</article>`).join('');
  if (id && !data) return redirect(res,base);
  if (editId && !editing) return redirect(res,base);
  if (data) {
    const client=[data.cliente,data.apellidos].filter(Boolean).join(' ');
    const split=value=>String(value||'').split(/[T ]/);
    const [deliveryDate,deliveryTime]=split(data.entrega);
    const [deadlineDate,deadlineTime]=split(data.liquidacion);
    const details=[
      ['Nombre del cliente',client],['Teléfono',data.telefono],['Correo electrónico',data.email||'No aplica'],
      ['Evento',data.evento],['Fecha y hora del evento',displayDeliveryDateTime(data.fecha_evento,data.hora_evento)],
      ['Fecha y hora de entrega',displayDeliveryDateTime(deliveryDate,deliveryTime)],
      ['Fecha programada de liquidación',deadlineDate?`${displayDate(deadlineDate)} a las ${displayTime(deadlineTime)}`:'Sin fecha'],
      ['Pastel o postre',data.producto],['Descripción del pedido',data.descripcion],['Servicios adicionales',data.adicionales],
      ['Descuento',data.descuento?money(data.descuento):'Sin descuento'],['Notas',data.notas],['Total',money(data.total)]
    ];
    if (url.searchParams.has('pdf')) {
      const pick=labels=>details.filter(([key,value])=>labels.includes(key)&&value&&!/^(no aplica|sin dato|sin fecha|sin fecha y hora)$/i.test(value));
      const phone=String(data.telefono||'').replace(/^(\d{2})(\d{4})(\d{4})$/,'($1) $2 $3');
      const customer=pick(['Nombre del cliente','Correo electrónico']);
      if(phone)customer.splice(1,0,['Teléfono',phone]);
      const expiry=displayDate(selected.vence);
      const design=await pdfDesignImage(orderDesignImage({get:key=>key==='diseno_imagen_data'?data.diseno:null})?.data);
      return writeBrandedPdf(res,`Cotización #${id}`,`Cotizacion-${id}.pdf`,[
        {title:'Datos del cliente',fields:customer},
        {title:'Evento y entrega',fields:pick(['Evento','Fecha y hora del evento','Fecha y hora de entrega','Fecha programada de liquidación'])},
        {title:'Producto solicitado',fields:pick(['Pastel o postre']),lines:[data.descripcion,data.adicionales? 'Servicios adicionales: '+data.adicionales:'',data.notas?'Notas: '+data.notas:''].filter(Boolean)},
        {title:'Resumen económico',fields:[...(Number(data.descuento)>0?[['Descuento',money(data.descuento)]]:[]),['Total',money(data.total)]]},
        ...(design?[{title:'Foto del diseño',image:design}]:[])
      ],false,`Válida hasta el ${expiry}`);
    }
    const contract=data.pedido_id?`<a class="btn btn-secondary" href="/admin/ver_pedido.php?id=${Number(data.pedido_id)}">Ver pedido contratado</a>`:
      data.catalogo&&!selected.vencida?`<form method="POST" action="${base}"><input type="hidden" name="action" value="contratar"><input type="hidden" name="id" value="${id}"><button class="btn btn-primary">Contratar el servicio</button></form>`:'';
    const image=data.diseno?`<button type="button" class="order-design-trigger" onclick="document.getElementById('quote-image').showModal()" aria-label="Ampliar imagen"><img class="order-design-thumbnail" src="${esc(data.diseno)}" alt="Diseño de la cotización"></button><dialog id="quote-image" class="image-lightbox" aria-label="Diseño de la cotización" onclick="if(event.target===this)this.close()"><button class="image-lightbox-close" type="button" onclick="this.closest('dialog').close()" aria-label="Cerrar">×</button><img src="${esc(data.diseno)}" alt="Diseño completo"></dialog>`:'';
    return html(res,layout('Cotización',`<div class="page-heading split quote-view-header"><h1>Cotización #${id}</h1><div class="quote-actions"><a class="btn btn-secondary" href="${base}?id=${id}&amp;pdf=1">Descargar Cotización</a><a class="btn btn-primary" href="${base}">Regresar</a></div></div><section class="card summary-card quote-detail"><p>Vence el ${displayDate(selected.vence)} · ${selected.vencida?'Vencida':'Vigente'}</p><dl>${details.map(([label,value])=>`<div><dt>${label}</dt><dd>${esc(value||'Sin dato')}</dd></div>`).join('')}</dl>${image}<div class="quote-footer">${contract}</div></section>`,true,await unread()));
  }
  const notice = error ? `<p class="error-banner">${error}</p>` : url.searchParams.has('error') ? '<p class="error-banner">Esta cotización ya no puede contratarse. Registra una nueva.</p>' : url.searchParams.has('guardada') ? '<p class="success-banner">Cotización guardada.</p>' : '';
  html(res,layout('Cotizaciones',`<div class="page-heading"><h1>Cotizaciones</h1></div>${notice}${editing?`<a class="btn btn-secondary" href="${base}">Regresar</a>`:''}
    <section class="card"><h2>${editing?'Editar cotización':'Nueva cotización'}</h2>${selected?`<p>Vence el ${displayDate(selected.vence)} · ${selected.vencida?'Vencida':'Vigente'}</p>`:''}<form method="POST" class="quote-workspace order-form compact order-image-form" id="quote-form">${group('Datos del cliente',3,['cliente','apellidos','telefono','email'].map(control).join(''))}
    ${group('Evento y entrega',3,['evento','fecha_evento','hora_evento','entrega','liquidacion'].map(control).join(''))}
    ${group('Detalles del pedido',2,control('producto')+control('descuento')+'<div class="quote-span">'+control('descripcion')+'</div>'+control('adicionales')+control('notas'))}
    <fieldset class="quote-group"><legend>Foto del diseño</legend>
    <label class="wide order-design-upload"><span>Adjuntar imagen</span><input type="file" accept="image/png,image/jpeg,image/webp,image/gif,image/avif" data-order-design-file><input type="hidden" name="diseno_imagen_data" data-order-design-data><input type="hidden" data-order-design-name><img data-order-design-preview alt="Vista previa del diseño" hidden></label></fieldset>
    <div class="quote-footer"><label class="courtesy-option"><input type="checkbox" name="cortesia" value="1" ${draft.cortesia?'checked':''}>Cortesía</label>${control('total')}
    <button class="btn btn-primary">${editing?'Guardar cambios':'Guardar cotización'}</button>${editing?`<a class="btn btn-secondary" href="${base}">Cancelar</a>`:''}</div></form></section>
    ${editing?'':`<section class="card"><h2>Cotizaciones registradas</h2><div class="order-list">${rows||'<p>Sin cotizaciones registradas.</p>'}</div></section><dialog id="quote-delete" class="cancel-order-dialog" aria-labelledby="quote-delete-title"><form method="POST" action="${base}"><h2 id="quote-delete-title">¿Estás seguro de que quieres eliminar esta cotización?</h2><input type="hidden" name="action" value="eliminar"><input type="hidden" name="id"><div class="dialog-actions"><button type="submit" class="btn btn-danger">Sí, eliminar</button><button type="button" class="btn btn-secondary" onclick="this.closest('dialog').close()" autofocus>Cancelar</button></div></form></dialog><script>(()=>{const dialog=document.getElementById('quote-delete');document.querySelectorAll('[data-delete-quote]').forEach(button=>button.addEventListener('click',()=>{dialog.querySelector('[name=id]').value=button.dataset.deleteQuote;dialog.showModal()}))})();</script>`}
    <script>(()=>{const form=document.getElementById('quote-form'),fields=form.elements;
    const products=new Map(${JSON.stringify(products.map(item=>[item.nombre,[Number(item.precio_base),item.caracteristicas]])).replaceAll('<','\\u003c')});
    const calculate=()=>{fields.email.disabled=fields.sin_email.checked;fields.email.required=!fields.sin_email.checked;fields.email.placeholder=fields.sin_email.checked?'No Aplica':'Correo electrónico';const product=products.get(fields.producto.value),base=product?.[0]||0;
    const discount=[...document.querySelectorAll('#quote-discounts option')].find(option=>option.value===fields.descuento_nombre.value);
    fields.descuento_id.value=discount?.dataset.id||'';
    const value=Number(discount?.dataset.value||0), reduction=discount?.dataset.kind==='porcentaje'?base*Math.min(value,100)/100:Math.min(base,value);
    const services=[...form.querySelectorAll('[name="servicio"]:checked')].reduce((sum,item)=>sum+Number(item.dataset.price),0);
    fields.total.value=(fields.cortesia.checked?0:base-reduction+services).toFixed(2);
    const [hour,minute]=fields.hora_evento.value.split(':').map(Number),m=Math.max(0,hour*60+minute-120);
    const deadline=fields.fecha_evento.value&&fields.hora_evento.value?String(Math.floor(m/60)).padStart(2,'0')+':'+String(m%60).padStart(2,'0'):'';
    fields.liquidacion.value=deadline;
    const delivery=deadline?fields.fecha_evento.value+'T'+deadline:'';
    if(!fields.entrega.value||fields.entrega.value===fields.entrega.dataset.suggested)fields.entrega.value=delivery;
    fields.entrega.dataset.suggested=delivery;
    fields.producto.setCustomValidity(product?'':'Selecciona un pastel o postre del catálogo.');
    fields.descuento_nombre.setCustomValidity(fields.descuento_nombre.value&&!discount?'Selecciona un descuento registrado.':'');};
    fields.producto.addEventListener('change',()=>{fields.descripcion.value=products.get(fields.producto.value)?.[1]||'';calculate()});
    form.addEventListener('input',calculate);form.querySelector('[data-service-search]').addEventListener('input',event=>{const search=event.target.value.toLowerCase();form.querySelectorAll('[data-quote-service]').forEach(label=>label.hidden=!label.textContent.toLowerCase().includes(search))});calculate()})();
    </script>${orderImageUploadScript()}`,true,await unread()));
}

async function clientsPage(req, res, url) {
  const form = req.method === 'POST' ? await formBody(req) : new URLSearchParams();
  if (req.method === 'POST' && form.get('delete_client') === '1') {
    const id = Number(form.get('id'));
    const [usage] = await query('SELECT COUNT(*) total FROM pedidos WHERE cliente_id=?',[id]);
    if (Number(usage?.total || 0) > 0) return redirect(res,'/admin/clientes.php?error=cliente_con_pedidos');
    await query('DELETE FROM clientes WHERE id=?',[id]);
    return redirect(res,'/admin/clientes.php?eliminado=1');
  }
  if (req.method === 'POST' && form.get('action') === 'save_client') {
    const id = Number(form.get('id'));
    const nombre = String(form.get('nombre') || '').trim();
    const apellidos = String(form.get('apellidos') || '').trim();
    const telefono = String(form.get('telefono') || '').trim();
    const emailValue = String(form.get('email') || '').trim();
    const email = form.get('sin_email') === '1' || !emailValue ? null : emailValue;
    if (!nombre || nombre.length>100 || !apellidos || apellidos.length>100 || !/^[+\d(). -]{7,20}$/.test(telefono) || telefono.replace(/\D/g,'').length<7 || (form.get('sin_email')!=='1' && (!email || email.length>100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)))) {
      return redirect(res,'/admin/clientes.php?error=datos');
    }
    if (id) await query('UPDATE clientes SET nombre=?,apellidos=?,email=?,telefono=? WHERE id=?',[nombre,apellidos,email,telefono,id]);
    else {
      const duplicate = await query("SELECT id FROM clientes WHERE LOWER(TRIM(nombre))=LOWER(?) AND LOWER(COALESCE(apellidos,''))=LOWER(?) AND COALESCE(TRIM(telefono),'')=? AND COALESCE(LOWER(TRIM(email)),'')=? LIMIT 1",[nombre,apellidos,telefono,String(email || '').toLowerCase()]);
      if (!duplicate.length) await query('INSERT INTO clientes(nombre,apellidos,email,telefono) VALUES(?,?,?,?)',[nombre,apellidos,email,telefono]);
    }
    return redirect(res,'/admin/clientes.php');
  }
  const search=String(url.searchParams.get('q')||'').trim();
  const clients = search
    ? await query('SELECT * FROM clientes WHERE CONCAT_WS(\' \',nombre,apellidos) LIKE ? ORDER BY nombre',[`%${search}%`])
    : await query('SELECT * FROM clientes ORDER BY nombre');
  const rows = clients.map(c => { const noEmail=!c.email; return `<tr><td>${esc([c.nombre,c.apellidos].filter(Boolean).join(' '))}</td><td>${noEmail?'<span class="muted-note">No Aplica</span>':esc(c.email)}</td><td>${esc(c.telefono||'')}</td><td><button type="button" class="btn btn-secondary" data-edit-client data-client-id="${c.id}" data-client-name="${esc(c.nombre)}" data-client-surname="${esc(c.apellidos)}" data-client-email="${esc(c.email||'')}" data-client-phone="${esc(c.telefono||'')}" data-client-no-email="${noEmail?'1':'0'}">Editar cliente</button></td></tr>`; }).join('');
  const notice = url.searchParams.get('error')==='datos' ? '<p class="error-banner">Completa el nombre, los apellidos, el teléfono y el correo o marca la opción sin correo.</p>' : url.searchParams.get('eliminado') === '1' ? '<p class="success-banner">Cliente eliminado correctamente.</p>' : url.searchParams.get('error') === 'cliente_con_pedidos' ? '<p class="error-banner">No se puede eliminar este cliente porque tiene pedidos registrados.</p>' : '';
  const content = `<div class="page-heading split"><div><p class="eyebrow">DIRECTORIO</p><h1>Clientes</h1></div><button type="button" class="btn btn-primary" data-reveal="nuevo-cliente">REGISTRAR CLIENTE</button></div>${notice}<section id="nuevo-cliente" class="card reveal-panel" hidden><h2>Registro de cliente</h2><form method="POST" class="order-form compact unified-editor-form"><input type="hidden" name="action" value="save_client"><label>Nombre<input name="nombre" required></label><div class="client-email-field"><label>Correo electrónico<input type="email" name="email" data-client-email required></label><label class="client-no-email"><input type="checkbox" name="sin_email" value="1" data-no-client-email><span>No tiene correo electrónico</span></label></div><label>Número celular<input name="telefono"></label><button class="btn btn-primary">Guardar cliente</button></form></section><section class="card"><h2>CLIENTES REGISTRADOS</h2><form class="search-form" method="GET"><label>Buscar cliente:<input type="search" name="q" value="${esc(search)}" placeholder="Escribe el nombre del cliente" autocomplete="off"></label>${search?'<a class="btn btn-secondary" href="/admin/clientes.php">Descartar</a>':'<button class="btn btn-secondary">Buscar</button>'}</form><div class="table-scroll"><table class="data-table"><thead><tr><th>Cliente</th><th>Correo</th><th>Número celular</th><th>Acción</th></tr></thead><tbody>${rows || `<tr><td colspan="4">${search?'No se encontraron clientes con ese nombre.':'No hay clientes registrados.'}</td></tr>`}</tbody></table></div></section><dialog id="edit-client-dialog" class="catalog-edit-dialog client-edit-dialog"><form method="POST" class="order-form compact unified-editor-form client-edit-form client-save-form"><input type="hidden" name="action" value="save_client"><input type="hidden" name="id" data-edit-client-id><div class="reveal-panel-heading client-edit-heading wide"><div><p class="eyebrow">ACTUALIZAR CONTACTO</p><h2>Editar cliente</h2><small>Modifica la información de contacto y guarda los cambios.</small></div><button type="button" class="btn btn-secondary" data-close-client-edit>Cerrar</button></div><label class="client-form-field"><span>Nombre</span><input name="nombre" autocomplete="given-name" data-edit-client-name required></label><label class="client-form-field"><span>Apellidos</span><input name="apellidos" autocomplete="family-name" data-edit-client-surname required></label><div class="client-email-field"><label class="client-form-field"><span>Correo electrónico</span><input type="email" name="email" autocomplete="email" data-client-email data-edit-client-email required></label><label class="client-no-email"><input type="checkbox" name="sin_email" value="1" data-no-client-email data-edit-client-no-email><span><b>Cliente sin correo electrónico</b><small>El teléfono será el medio de contacto principal.</small></span></label></div><label class="client-form-field"><span>Número de teléfono</span><input type="tel" name="telefono" autocomplete="tel" inputmode="tel" required data-edit-client-phone></label><div class="client-edit-actions wide"><button type="submit" name="delete_client" value="1" class="btn btn-danger" data-delete-client formnovalidate>Eliminar cliente</button><div class="button-group"><button type="submit" class="btn btn-primary">Guardar cambios</button><button type="button" class="btn btn-secondary" data-close-client-edit>Cancelar</button></div></div></form></dialog><script>(()=>{const syncEmailChoice=checkbox=>{const scope=checkbox.closest('.client-email-field'),email=scope?.querySelector('[data-client-email]');if(!email)return;email.disabled=checkbox.checked;email.required=!checkbox.checked;email.placeholder=checkbox.checked?'No Aplica':'Correo electrónico';if(checkbox.checked)email.value=''};document.querySelectorAll('[data-no-client-email]').forEach(checkbox=>{syncEmailChoice(checkbox);checkbox.addEventListener('change',()=>syncEmailChoice(checkbox))});document.querySelectorAll('[data-reveal]').forEach(button=>button.addEventListener('click',()=>{const panel=document.getElementById(button.dataset.reveal);panel.hidden=!panel.hidden;button.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)panel.querySelector('input:not([type=hidden])')?.focus()}));document.querySelectorAll('.client-save-form').forEach(form=>form.addEventListener('submit',event=>{const button=event.submitter,deleting=button?.matches('[data-delete-client]');if(deleting&&!confirm('¿Eliminar este cliente? Esta acción no se puede deshacer.')){event.preventDefault();return}if(form.dataset.submitting==='true'){event.preventDefault();return}if(deleting){const intent=document.createElement('input');intent.type='hidden';intent.name='delete_client';intent.value='1';form.append(intent)}form.dataset.submitting='true';form.setAttribute('aria-busy','true');if(button){button.disabled=true;button.textContent=deleting?'Eliminando…':form.classList.contains('client-edit-form')?'Guardando cambios…':'Guardando cliente…'}}));const dialog=document.getElementById('edit-client-dialog');document.querySelectorAll('[data-edit-client]').forEach(button=>button.addEventListener('click',()=>{dialog.querySelector('[data-edit-client-id]').value=button.dataset.clientId;dialog.querySelector('[data-edit-client-name]').value=button.dataset.clientName;dialog.querySelector('[data-edit-client-surname]').value=button.dataset.clientSurname;dialog.querySelector('[data-edit-client-email]').value=button.dataset.clientEmail;dialog.querySelector('[data-edit-client-phone]').value=button.dataset.clientPhone;const checkbox=dialog.querySelector('[data-edit-client-no-email]');checkbox.checked=button.dataset.clientNoEmail==='1';syncEmailChoice(checkbox);dialog.showModal();dialog.querySelector('[data-edit-client-name]').focus()}));dialog.querySelectorAll('[data-close-client-edit]').forEach(button=>button.addEventListener('click',()=>dialog.close()))})();</script>`;
  const clientContent = content
    .replace('<section id="nuevo-cliente" class="card reveal-panel" hidden><h2>Registro de cliente</h2>','<section id="nuevo-cliente" class="card reveal-panel client-registration-card" hidden><div class="reveal-panel-heading client-form-heading"><div class="client-form-title"><div><p class="eyebrow">NUEVO CONTACTO</p><h2>Registro de cliente</h2><small>Agrega la información necesaria para identificar y contactar al cliente.</small></div></div><button type="button" class="btn btn-secondary" data-close-new-client>Cerrar</button></div>')
    .replace('<form method="POST" class="order-form compact unified-editor-form"><input type="hidden" name="action" value="save_client"><label>Nombre<input name="nombre" required></label><div class="client-email-field"><label>Correo electrónico<input type="email" name="email" data-client-email required></label><label class="client-no-email"><input type="checkbox" name="sin_email" value="1" data-no-client-email><span>No tiene correo electrónico</span></label></div><label>Número celular<input name="telefono"></label><button class="btn btn-primary">Guardar cliente</button></form>','<form method="POST" class="order-form compact unified-editor-form client-registration-form client-save-form"><input type="hidden" name="action" value="save_client"><label class="client-form-field"><span>Nombre(s)</span><input name="nombre" autocomplete="given-name" placeholder="Escribe aquí el nombre o nombres del cliente" required></label><label class="client-form-field"><span>Apellidos</span><input name="apellidos" autocomplete="family-name" placeholder="Escribe aquí los apellidos paterno y materno del cliente" required></label><div class="client-email-field"><label class="client-form-field"><span>Correo electrónico</span><input type="email" name="email" autocomplete="email" placeholder="Escribe aquí el correo electrónico del cliente" data-client-email required></label><label class="client-no-email"><input type="checkbox" name="sin_email" value="1" data-no-client-email><span><b>Cliente sin correo electrónico</b><small>Podrás registrar el cliente únicamente con su teléfono.</small></span></label></div><label class="client-form-field"><span>Número de teléfono</span><input type="tel" name="telefono" autocomplete="tel" inputmode="tel" required placeholder="Escribe aquí el número de teléfono del cliente"></label><div class="client-form-actions"><p>Revisa que los datos sean correctos antes de guardar.</p><button type="submit" class="btn btn-primary">Guardar cliente</button></div></form>')
    + `<script>(()=>{const panel=document.getElementById('nuevo-cliente'),openButton=document.querySelector('[data-reveal="nuevo-cliente"]'),closeButton=document.querySelector('[data-close-new-client]');closeButton?.addEventListener('click',()=>{panel.hidden=true;openButton.setAttribute('aria-expanded','false');openButton.focus()})})();</script>`;
  html(res,layout('Clientes',clientContent,true,await unread()));
}

async function invitationsPage(req, res) {
  const form = req.method === 'POST' ? await formBody(req) : new URLSearchParams();
  if (req.method === 'POST' && form.get('action') === 'save_invitation') {
    const id = Number(form.get('id'));
    if (id) await query('UPDATE tipo_pastel SET nombre=?,precio_base=?,caracteristicas=? WHERE id=?',[form.get('nombre'),Number(form.get('precio')),form.get('descripcion'),id]);
    else await query('INSERT INTO tipo_pastel(nombre,precio_base,caracteristicas) VALUES(?,?,?)',[form.get('nombre'),Number(form.get('precio')),form.get('descripcion')]);
    return redirect(res,'/admin/invitaciones.php');
  }
  const items = await query('SELECT * FROM tipo_pastel ORDER BY nombre');
  const rows = items.map(item => { const formId=`invitation-${item.id}`; return `<tr data-edit-row data-catalog-row data-filter-name="${esc(String(item.nombre).toLocaleLowerCase('es-MX'))}"><td><input form="${formId}" name="nombre" value="${esc(item.nombre)}" aria-label="Nombre del pastel o postre" disabled required></td><td><input form="${formId}" type="number" step="0.01" min="0" name="precio" value="${Number(item.precio_base).toFixed(2)}" aria-label="Precio" disabled required></td><td><textarea class="catalog-description" form="${formId}" name="descripcion" rows="4" aria-label="Descripción completa" disabled>${esc(item.caracteristicas)}</textarea></td><td><form id="${formId}" method="POST"><input type="hidden" name="action" value="save_invitation"><input type="hidden" name="id" value="${item.id}"><div class="edit-actions"><button type="button" class="btn btn-secondary" data-edit-button>Editar</button><button type="button" class="btn btn-secondary" data-cancel-edit hidden>Cancelar</button></div></form></td></tr>`; }).join('');
  const options = items.map(item=>`<option value="${esc(item.nombre)}"></option>`).join('');
  const content = `<div class="page-heading split"><div><p class="eyebrow">CATÁLOGO</p><h1>Registro de Pasteles &amp; Postres</h1></div><button type="button" class="btn btn-primary" data-reveal="nueva-invitacion">Crear pastel o postre</button></div><section id="nueva-invitacion" class="card reveal-panel" hidden><h2>Nuevo pastel o postre</h2><form method="POST" class="form-grid"><input type="hidden" name="action" value="save_invitation"><label>Nombre del pastel o postre<input name="nombre" required></label><label>Precio<input type="number" min="0" step="0.01" name="precio" required></label><label class="wide">Descripción del pastel o postre<textarea name="descripcion" rows="3"></textarea></label><button class="btn btn-primary">Guardar</button></form></section><section class="card"><h2>Pasteles &amp; Postres creados</h2><div class="catalog-search"><label>Buscar pastel o postre:<input type="search" data-catalog-search list="invitation-search-options" placeholder="Escribe el nombre del pastel o postre" autocomplete="off"><datalist id="invitation-search-options">${options}</datalist></label><button type="button" class="btn btn-secondary" data-search-action>Buscar</button></div><p class="catalog-no-results" data-no-results hidden>No se encontraron pasteles ni postres.</p><div class="table-scroll"><table class="data-table editable-table invitation-table"><thead><tr><th>Nombre del pastel o postre</th><th>Precio</th><th>Descripción completa</th><th>Acción</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No hay pasteles ni postres creados.</td></tr>'}</tbody></table></div></section><script>(()=>{const search=document.querySelector('[data-catalog-search]'),action=document.querySelector('[data-search-action]'),rows=[...document.querySelectorAll('[data-catalog-row]')],empty=document.querySelector('[data-no-results]');let filtered=false;const size=textarea=>{textarea.style.height='auto';textarea.style.height=textarea.scrollHeight+'px'};document.querySelectorAll('.catalog-description').forEach(size);const run=()=>{if(filtered){search.value='';rows.forEach(row=>row.hidden=false);empty.hidden=true;action.textContent='Buscar';filtered=false;search.focus();return}const value=search.value.trim().toLocaleLowerCase('es-MX');let visible=0;rows.forEach(row=>{const show=!value||row.dataset.filterName.includes(value);row.hidden=!show;if(show)visible++});empty.hidden=visible>0;action.textContent='Descartar';filtered=true};action?.addEventListener('click',run);search?.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();run()}});document.querySelector('[data-reveal]')?.addEventListener('click',event=>{const button=event.currentTarget,panel=document.getElementById(button.dataset.reveal);panel.hidden=!panel.hidden;button.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)panel.querySelector('input:not([type=hidden])')?.focus()});document.querySelectorAll('[data-edit-button]').forEach(button=>button.addEventListener('click',()=>{const row=button.closest('[data-edit-row]'),fields=[...row.querySelectorAll('[form]')].filter(field=>!field.matches('form'));if(fields.some(field=>field.disabled)){fields.forEach(field=>field.disabled=false);button.textContent='Guardar cambios';button.classList.replace('btn-secondary','btn-primary');fields[0]?.focus();row.querySelectorAll('textarea').forEach(size)}else button.form.requestSubmit()}))})();</script>`;
  const invitationContent = content
    .replace('<section id="nueva-invitacion" class="card reveal-panel" hidden><h2>Nuevo pastel o postre</h2>','<section id="nueva-invitacion" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Nuevo pastel o postre</h2><button type="button" class="btn btn-secondary" data-close-invitation>Cerrar</button></div>')
    + `<script>(()=>{const panel=document.getElementById('nueva-invitacion'),openButton=document.querySelector('[data-reveal="nueva-invitacion"]'),closeButton=document.querySelector('[data-close-invitation]');closeButton?.addEventListener('click',()=>{panel.hidden=true;openButton.setAttribute('aria-expanded','false');openButton.focus()})})();</script>`;
  html(res,layout('Registro de Pasteles &amp; Postres',invitationContent,true,await unread()));
}

async function extrasPage(req, res) {
  const form = req.method === 'POST' ? await formBody(req) : new URLSearchParams();
  if (req.method === 'POST' && form.get('action') === 'save_extra') {
    const id = Number(form.get('id'));
    if (id) await query('UPDATE servicios_adicionales SET nombre=?,precio=?,descripcion=? WHERE id=?',[form.get('nombre'),Number(form.get('precio')),form.get('descripcion'),id]);
    else await query('INSERT INTO servicios_adicionales(nombre,precio,descripcion) VALUES(?,?,?)',[form.get('nombre'),Number(form.get('precio')),form.get('descripcion')]);
    return redirect(res,'/admin/adicionales.php');
  }
  const items = await query('SELECT * FROM servicios_adicionales ORDER BY nombre');
  const rows = items.map(item => `<tr data-catalog-row data-filter-name="${esc(String(item.nombre).toLocaleLowerCase('es-MX'))}"><td><strong>${esc(item.nombre)}</strong></td><td>${money(item.precio)}</td><td class="service-description-cell">${esc(item.descripcion)||'<span class="muted-note">Sin descripción registrada.</span>'}</td><td><button type="button" class="btn btn-secondary" data-edit-extra data-extra-id="${item.id}" data-extra-name="${esc(item.nombre)}" data-extra-price="${Number(item.precio).toFixed(2)}" data-extra-description="${esc(item.descripcion||'')}">Editar servicio</button></td></tr>`).join('');
  const options = items.map(item=>`<option value="${esc(item.nombre)}"></option>`).join('');
  const content = `<div class="page-heading split"><div><p class="eyebrow">CATÁLOGO</p><h1>Servicios Adicionales</h1></div><button type="button" class="btn btn-primary" data-reveal="nuevo-servicio">Crear servicio adicional</button></div><section id="nuevo-servicio" class="card reveal-panel" hidden><h2>Registrar servicio adicional</h2><form method="POST" class="form-grid"><input type="hidden" name="action" value="save_extra"><label>Nombre del servicio adicional<input name="nombre" required></label><label>Precio<input type="number" min="0" step="0.01" name="precio" required></label><label class="wide">Descripción del servicio<textarea name="descripcion" rows="3" placeholder="Describe lo que incluye este servicio"></textarea></label><button class="btn btn-primary">Guardar servicio</button></form></section><section class="card"><h2>Servicios creados</h2><div class="catalog-search"><label>Buscar servicio adicional:<input type="search" data-catalog-search list="service-search-options" placeholder="Escribe el nombre del servicio" autocomplete="off"><datalist id="service-search-options">${options}</datalist></label><button type="button" class="btn btn-secondary" data-search-action>Buscar</button></div><p class="catalog-no-results" data-no-results hidden>No se encontraron servicios.</p><div class="table-scroll"><table class="data-table editable-table service-table"><thead><tr><th>Nombre del servicio</th><th>Precio</th><th>Descripción</th><th>Acción</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No hay servicios adicionales.</td></tr>'}</tbody></table></div></section><script>(()=>{const search=document.querySelector('[data-catalog-search]'),action=document.querySelector('[data-search-action]'),rows=[...document.querySelectorAll('[data-catalog-row]')],empty=document.querySelector('[data-no-results]');let filtered=false;const size=textarea=>{textarea.style.height='auto';textarea.style.height=textarea.scrollHeight+'px'};document.querySelectorAll('.catalog-description').forEach(size);const run=()=>{if(filtered){search.value='';rows.forEach(row=>row.hidden=false);empty.hidden=true;action.textContent='Buscar';filtered=false;search.focus();return}const value=search.value.trim().toLocaleLowerCase('es-MX');let visible=0;rows.forEach(row=>{const show=!value||row.dataset.filterName.includes(value);row.hidden=!show;if(show)visible++});empty.hidden=visible>0;action.textContent='Descartar';filtered=true};action?.addEventListener('click',run);search?.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();run()}});document.querySelector('[data-reveal]')?.addEventListener('click',event=>{const button=event.currentTarget,panel=document.getElementById(button.dataset.reveal);panel.hidden=!panel.hidden;button.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)panel.querySelector('input:not([type=hidden])')?.focus()});document.querySelectorAll('[data-edit-button]').forEach(button=>button.addEventListener('click',()=>{const row=button.closest('[data-edit-row]'),fields=[...row.querySelectorAll('[form]')].filter(field=>!field.matches('form'));if(fields.some(field=>field.disabled)){fields.forEach(field=>field.disabled=false);button.textContent='Guardar cambios';button.classList.replace('btn-secondary','btn-primary');fields[0]?.focus();row.querySelectorAll('textarea').forEach(size)}else button.form.requestSubmit()}))})();</script>`;
  const extraContent = content
    .replace('<section id="nuevo-servicio" class="card reveal-panel" hidden><h2>Registrar servicio adicional</h2>','<section id="nuevo-servicio" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Registrar servicio adicional</h2><button type="button" class="btn btn-secondary" data-close-extra>Cerrar</button></div>')
    + `<dialog id="edit-extra-dialog" class="catalog-edit-dialog"><form method="POST" class="form-grid"><input type="hidden" name="action" value="save_extra"><input type="hidden" name="id" data-extra-edit-id><div class="reveal-panel-heading wide"><h2>Editar servicio adicional</h2><button type="button" class="btn btn-secondary" data-close-extra-edit>Cerrar</button></div><label>Nombre del servicio<input name="nombre" data-extra-edit-name required></label><label>Precio<input type="number" min="0" step="0.01" name="precio" data-extra-edit-price required></label><label class="wide">Descripción del servicio<textarea name="descripcion" rows="5" data-extra-edit-description></textarea></label><button class="btn btn-primary">Guardar cambios</button><button type="button" class="btn btn-secondary" data-close-extra-edit>Cancelar</button></form></dialog><script>(()=>{const panel=document.getElementById('nuevo-servicio'),openButton=document.querySelector('[data-reveal="nuevo-servicio"]'),closeButton=document.querySelector('[data-close-extra]'),dialog=document.getElementById('edit-extra-dialog');closeButton?.addEventListener('click',()=>{panel.hidden=true;openButton.setAttribute('aria-expanded','false');openButton.focus()});document.querySelectorAll('[data-edit-extra]').forEach(button=>button.addEventListener('click',()=>{dialog.querySelector('[data-extra-edit-id]').value=button.dataset.extraId;dialog.querySelector('[data-extra-edit-name]').value=button.dataset.extraName;dialog.querySelector('[data-extra-edit-price]').value=button.dataset.extraPrice;dialog.querySelector('[data-extra-edit-description]').value=button.dataset.extraDescription;dialog.showModal();dialog.querySelector('[data-extra-edit-name]').focus()}));dialog.querySelectorAll('[data-close-extra-edit]').forEach(button=>button.addEventListener('click',()=>dialog.close()))})();</script>`;
  html(res,layout('Servicios Adicionales',extraContent,true,await unread()));
}

async function verifyAdministratorPassword(password) {
  const setting=await one("SELECT valor FROM configuracion_portal WHERE clave='password_administrador'");
  return Boolean(setting&&await passwordMatches(password,setting.valor));
}

async function discountsPage(req,res) {
  const form=req.method==='POST'?await formBody(req):new URLSearchParams();
  if(req.method==='POST'&&form.get('action')==='save_discount'){
    const id=Number(form.get('id')),name=String(form.get('nombre')||'').trim();
    const type=form.get('tipo')==='fijo'?'fijo':'porcentaje';
    const value=Math.max(0,Number(form.get('valor'))||0),description=String(form.get('descripcion')||'').trim();
    const active=form.get('activo')==='1'?1:0;
    if(name&&value>0){
      if(id)await query('UPDATE descuentos SET nombre=?,tipo=?,valor=?,descripcion=?,activo=? WHERE id=?',[name,type,value,description,active,id]);
      else await query('INSERT INTO descuentos(nombre,tipo,valor,descripcion,activo) VALUES(?,?,?,?,1)',[name,type,value,description]);
    }
    return redirect(res,'/admin/descuentos.php');
  }
  const items=await query('SELECT * FROM descuentos ORDER BY activo DESC,nombre');
  const rows=items.map(item=>{const formId=`discount-${item.id}`;return `<tr data-edit-row><td><input form="${formId}" name="nombre" value="${esc(item.nombre)}" disabled required></td><td><select form="${formId}" name="tipo" disabled><option value="porcentaje" ${item.tipo==='porcentaje'?'selected':''}>Porcentaje</option><option value="fijo" ${item.tipo==='fijo'?'selected':''}>Cantidad fija</option></select></td><td><input form="${formId}" type="number" min="0.01" step="0.01" name="valor" value="${Number(item.valor).toFixed(2)}" disabled required></td><td><textarea form="${formId}" name="descripcion" rows="2" disabled>${esc(item.descripcion||'')}</textarea></td><td><label class="inline-checkbox"><input form="${formId}" type="checkbox" name="activo" value="1" ${Number(item.activo)?'checked':''} disabled>Disponible</label></td><td><form id="${formId}" method="POST"><input type="hidden" name="action" value="save_discount"><input type="hidden" name="id" value="${item.id}"><div class="edit-actions"><button type="button" class="btn btn-secondary" data-edit-button>Editar descuento</button><button type="button" class="btn btn-secondary" data-cancel-edit hidden>Cancelar</button></div></form></td></tr>`}).join('');
  const content=`<div class="page-heading split"><div><p class="eyebrow">CATÁLOGO</p><h1>Descuentos</h1><p>Los descuentos se aplican al precio del pastel o postre, antes de sumar servicios adicionales.</p></div><button type="button" class="btn btn-primary" data-reveal="nuevo-descuento">Crear descuento</button></div><section id="nuevo-descuento" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Nuevo descuento</h2><button type="button" class="btn btn-secondary" data-close-discount>Cerrar</button></div><form method="POST" class="form-grid"><input type="hidden" name="action" value="save_discount"><label>Nombre<input name="nombre" required></label><label>Tipo<select name="tipo"><option value="porcentaje">Porcentaje</option><option value="fijo">Cantidad fija</option></select></label><label>Valor<input type="number" name="valor" min="0.01" step="0.01" required></label><label class="wide">Descripción<textarea name="descripcion" rows="3"></textarea></label><button class="btn btn-primary">Guardar descuento</button></form></section><section class="card"><h2>Descuentos registrados</h2><div class="table-scroll"><table class="data-table editable-table"><thead><tr><th>Nombre</th><th>Tipo</th><th>Valor</th><th>Descripción</th><th>Estado</th><th>Acción</th></tr></thead><tbody>${rows||'<tr><td colspan="6">No hay descuentos registrados.</td></tr>'}</tbody></table></div></section><script>(()=>{const panel=document.getElementById('nuevo-descuento'),open=document.querySelector('[data-reveal="nuevo-descuento"]'),close=document.querySelector('[data-close-discount]');open?.addEventListener('click',()=>{panel.hidden=false;open.setAttribute('aria-expanded','true');panel.querySelector('input:not([type=hidden])')?.focus()});close?.addEventListener('click',()=>{panel.hidden=true;open.setAttribute('aria-expanded','false');open.focus()})})();</script>`;
  html(res,layout('Descuentos',content,true,await unread()));
}

async function ordersPage(req, res, url) {
  const form = req.method === 'POST' ? await formBody(req) : new URLSearchParams();
  if (req.method === 'POST' && form.get('action') === 'create_order') {
    const conn = await db().getConnection();
    try {
      await conn.beginTransaction();
      const clientId = Number(form.get('cliente_id'));
      const invitationId = Number(form.get('tipo_id'));
      const courtesy = form.get('cortesia') === '1';
      const discountId = Number(form.get('descuento_id')) || null;
      const [[client]] = await conn.execute('SELECT CONCAT_WS(\' \',nombre,apellidos) nombre,email,telefono FROM clientes WHERE id=?',[clientId]);
      const [[invitation]] = await conn.execute('SELECT nombre,precio_base,caracteristicas FROM tipo_pastel WHERE id=?',[invitationId]);
      const [[discount]] = discountId ? await conn.execute('SELECT id,nombre,tipo,valor FROM descuentos WHERE id=? AND activo=1',[discountId]) : [[null]];
      if (!client || !invitation) throw new Error('Cliente o pastel/postre inválidos');
      if (discountId && !discount) throw new Error('Descuento inválido');
      const chosenServices=[];
      for (const serviceId of form.getAll('servicios')) {
        const [[service]] = await conn.execute('SELECT nombre,precio,descripcion FROM servicios_adicionales WHERE id=?',[Number(serviceId)]);
        if (!service) throw new Error('Servicio adicional inválido');
        chosenServices.push({id:Number(serviceId),...service});
      }
      const discountAmount=discountAmountForPackage(discount,invitation.precio_base);
      const calculatedPrice=Math.max(0,Number(invitation.precio_base)-discountAmount+chosenServices.reduce((sum,item)=>sum+Number(item.precio),0));
      const finalPrice=courtesy?0:calculatedPrice;
      const delivery=deliveryParts(form.get('fecha_hora_entrega'),form.get('fecha_evento'),form.get('hora_evento'));
      const designImage=orderDesignImage(form);
      const [created] = await conn.execute(`INSERT INTO pedidos(
        cliente_id,tipo_id,nombre_evento,fecha_evento,fecha_entrega,hora_entrega,fecha_liquidacion,hora_evento,precio_final,
        cliente_nombre_snapshot,cliente_email_snapshot,cliente_telefono_snapshot,
        invitacion_nombre_snapshot,invitacion_descripcion_snapshot,invitacion_precio_snapshot,notas,cortesia,
        descuento_id,descuento_nombre_snapshot,descuento_tipo_snapshot,descuento_valor_snapshot,descuento_monto_snapshot,
        diseno_imagen,diseno_imagen_mime,diseno_imagen_nombre
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,[
        clientId,invitationId,form.get('nombre_evento'),form.get('fecha_evento') || null,delivery.date,delivery.time,
        liquidationDeadline(form.get('fecha_evento'),form.get('hora_evento')),
        form.get('hora_evento') || null,finalPrice,client.nombre,client.email,client.telefono,
        invitation.nombre,invitation.caracteristicas,invitation.precio_base,String(form.get('notas')||'').trim()||null,courtesy?1:0,
        discount?.id||null,discount?.nombre||null,discount?.tipo||null,discount?.valor||null,discountAmount,
        designImage?.data||null,designImage?.mime||null,designImage?.name||null
      ]);
      for (const service of chosenServices) {
        await conn.execute('INSERT INTO pedido_servicios(pedido_id,servicio_id,servicio_nombre_snapshot,servicio_precio_snapshot,servicio_descripcion_snapshot) VALUES(?,?,?,?,?)',[created.insertId,service.id,service.nombre,service.precio,service.descripcion]);
      }
      await conn.commit();
      return redirect(res,'/admin/pedidos.php?creado=1');
    } catch (error) { await conn.rollback(); throw error; } finally { conn.release(); }
  }
  const clients = await query('SELECT id,CONCAT_WS(\' \',nombre,apellidos) nombre FROM clientes ORDER BY nombre');
  const invitations = await query('SELECT id,nombre,precio_base FROM tipo_pastel ORDER BY nombre');
  const extras = await query('SELECT id,nombre,precio,descripcion FROM servicios_adicionales ORDER BY nombre');
  const discounts = await query('SELECT id,nombre,tipo,valor,descripcion FROM descuentos WHERE activo=1 ORDER BY nombre');
  const currentSearch = (url.searchParams.get('actual') || '').trim();
  const finishedSearch = (url.searchParams.get('finalizado') || '').trim();
  const baseSql = `SELECT p.*,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,COALESCE(p.cliente_email_snapshot,c.email) email,COALESCE(p.invitacion_nombre_snapshot,t.nombre) invitacion_nombre,COALESCE((SELECT SUM(monto) FROM pagos WHERE pedido_id=p.id),0) pagado FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id LEFT JOIN tipo_pastel t ON t.id=p.tipo_id`;
  const current = await query(`${baseSql} WHERE p.entregado=0 AND p.cancelado=0 AND COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) LIKE ? ORDER BY COALESCE(p.fecha_entrega,p.fecha_evento)`,[`%${currentSearch}%`]);
  const finished = await query(`${baseSql} WHERE (p.entregado=1 OR p.cancelado=1) AND COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) LIKE ? ORDER BY COALESCE(p.fecha_cancelacion,p.fecha_entrega_real) DESC`,[`%${finishedSearch}%`]);
  const orderCards = rows => rows.map(r=>{
    const state=r.cancelado?'Cancelado':r.entregado?'Finalizado':'Actual';
    const paid=Number(r.pagado)||0,total=r.cancelado?paid:Number(r.precio_final);
    return `<article class="order-card"><div><span class="status ${r.cancelado?'cancelled':paid>=total?'paid':'pending'}">${r.cancelado?'Cancelado':paid>=total?'Liquidado':state}</span><h3><a href="/admin/ver_pedido.php?id=${r.id}">${esc(r.cliente_nombre)}</a></h3><p>${esc(r.nombre_evento||'Evento')} · ${displayDate(r.fecha_evento)}</p><p>${esc(r.invitacion_nombre)}</p></div><div class="order-money"><strong>${money(paid)}</strong><small>Recibido de ${money(total)}</small></div><div class="order-card-actions"><a class="btn receipt-primary" href="/admin/ver_pedido.php?id=${r.id}">Ver pedido</a><a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${r.id}">Historial de pagos</a></div></article>`;
  }).join('') || '<p class="empty-state">No se encontraron pedidos.</p>';
  const clientOptions = clients.map(c=>`<option value="${c.id}">${esc(c.nombre)}</option>`).join('');
  const clientPickerOptions = clients.map(c=>`<button type="button" class="client-picker-option" role="option" data-client-option data-client-id="${c.id}" data-client-name="${esc(c.nombre)}" data-client-filter="${esc(String(c.nombre).toLocaleLowerCase('es-MX'))}">${esc(c.nombre)}</button>`).join('') || '<p class="empty-state">No hay clientes registrados.</p>';
  const clientPickerField = `<label>Cliente registrado<div class="client-picker"><input id="client_search" type="search" placeholder="Escribe aquí el nombre completo del cliente" autocomplete="off" role="combobox" aria-autocomplete="list" aria-controls="client_search_results" aria-expanded="false" required><input id="client_id" type="hidden" name="cliente_id"><div id="client_search_results" class="client-picker-results" role="listbox" hidden>${clientPickerOptions}</div></div></label>`;
  const invitationOptions = invitations.map(i=>`<option value="${i.id}" data-price="${Number(i.precio_base)}">${esc(i.nombre)} - ${money(i.precio_base)}</option>`).join('');
  const invitationPickerOptions = invitations.map(i=>`<button type="button" class="client-picker-option invitation-picker-option" role="option" data-invitation-option data-invitation-id="${i.id}" data-invitation-name="${esc(i.nombre)}" data-invitation-price="${Number(i.precio_base)}" data-invitation-filter="${esc(String(i.nombre).toLocaleLowerCase('es-MX'))}"><span>${esc(i.nombre)}</span><small>${money(i.precio_base)}</small></button>`).join('') || '<p class="empty-state">No hay invitaciones registradas.</p>';
  const invitationPickerField = `<label class="invitation-picker-field">Pastel o postre<div class="client-picker invitation-picker"><input id="invitation_search" type="search" placeholder="Escribe el nombre del pastel o postre" autocomplete="off" role="combobox" aria-autocomplete="list" aria-controls="invitation_search_results" aria-expanded="false" required><input id="tipo_id" type="hidden" name="tipo_id" data-price=""><div id="invitation_search_results" class="client-picker-results" role="listbox" hidden>${invitationPickerOptions}</div></div></label>`;
  const extrasOptions = extras.map(x=>`<label class="check-option"><input type="checkbox" name="servicios" value="${x.id}" data-extra-price="${Number(x.precio)}"><span>${esc(x.nombre)} <small>${money(x.precio)}${x.descripcion?` · ${esc(x.descripcion)}`:''}</small></span></label>`).join('') || '<p>No hay servicios adicionales registrados.</p>';
  const discountOptions=discounts.map(x=>`<option value="${x.id}" data-discount-type="${x.tipo}" data-discount-value="${Number(x.valor)}">${esc(x.nombre)} - ${x.tipo==='porcentaje'?`${Number(x.valor)}%`:money(x.valor)}</option>`).join('');
  const createdNotice = url.searchParams.get('creado') === '1' ? '<p class="success-banner">Pedido guardado. La lista de pedidos actuales ya está actualizada.</p>' : '';
  const currentSearchForm = `<form class="search-form"><label>Buscar pedido:<input name="actual" value="${esc(currentSearch)}" placeholder="Escribir nombre del cliente"></label>${currentSearch ? '<a class="btn btn-secondary" href="/admin/pedidos.php">Descartar</a>' : '<button class="btn btn-secondary">Buscar</button>'}</form>`;
  const finishedSearchForm = `<form class="search-form"><label>Buscar pedido:<input name="finalizado" value="${esc(finishedSearch)}" placeholder="Escribir nombre del cliente"></label>${finishedSearch ? '<a class="btn btn-secondary" href="/admin/pedidos.php?tab=finished">Descartar</a>' : '<button class="btn btn-secondary">Buscar</button>'}</form>`;
  const content = `<div class="page-heading split"><div><p class="eyebrow">OPERACIÓN</p><h1>Pedidos</h1></div><button type="button" class="btn btn-primary" data-reveal="nuevo-pedido">CREAR NUEVO PEDIDO</button></div>${createdNotice}<section id="nuevo-pedido" class="card new-order reveal-panel" hidden><h2>Crear nuevo pedido</h2><form method="POST" class="order-form order-image-form"><input type="hidden" name="action" value="create_order"><label>Cliente registrado<select name="cliente_id" required><option value="">Selecciona un cliente</option>${clientOptions}</select></label><label>Evento<input name="nombre_evento" placeholder="Escribe aquí el tipo de evento" required></label><label>Fecha del evento<input id="fecha_evento_nuevo" type="date" name="fecha_evento" required></label><label>Hora del evento<input id="hora_evento_nueva" type="time" name="hora_evento" required></label><label>Fecha y hora de entrega<input id="fecha_hora_entrega_nueva" type="datetime-local" name="fecha_hora_entrega" required><small>Se calcula el mismo día, dos horas antes del evento; puedes modificarla.</small></label><label>Pastel o postre<select id="tipo_id" name="tipo_id" required><option value="">Selecciona un pastel o postre</option>${invitationOptions}</select></label><label class="wide order-design-upload">Foto del diseño del pastel<input type="file" accept="image/*" data-order-design-file><input type="hidden" name="diseno_imagen_data" data-order-design-data><input type="hidden" name="diseno_imagen_nombre" data-order-design-name><small>Acepta cualquier formato de imagen compatible, máximo 3 MB.</small><img data-order-design-preview alt="Vista previa del diseño" hidden></label><fieldset class="wide"><legend>Servicios adicionales</legend><div class="check-grid">${extrasOptions}</div></fieldset><label>Costo total (MXN)<input id="precio_final" type="number" min="0" step="0.01" name="precio_final" required></label><button class="btn btn-primary">Guardar pedido</button></form></section><section class="orders-workspace card"><div class="order-view-tabs" role="tablist" aria-label="Estado de los pedidos"><button type="button" class="order-view-tab active" role="tab" aria-selected="true" aria-controls="pedidos-actuales" data-order-tab="current">PEDIDOS ACTUALES <span>${current.length}</span></button><button type="button" class="order-view-tab" role="tab" aria-selected="false" aria-controls="pedidos-finalizados" data-order-tab="finished">PEDIDOS FINALIZADOS <span>${finished.length}</span></button></div><div id="pedidos-actuales" class="order-tab-panel" role="tabpanel" data-order-panel="current"><form class="search-form"><input name="actual" value="${esc(currentSearch)}" placeholder="Buscar por nombre del cliente"><button class="btn btn-secondary">Buscar</button></form><div class="order-list">${orderCards(current)}</div></div><div id="pedidos-finalizados" class="order-tab-panel" role="tabpanel" data-order-panel="finished" hidden><form class="search-form"><input name="finalizado" value="${esc(finishedSearch)}" placeholder="Buscar por nombre del cliente"><button class="btn btn-secondary">Buscar</button></form><div class="order-list">${orderCards(finished)}</div></div></section><script>(()=>{const reveal=document.querySelector('[data-reveal="nuevo-pedido"]'),panel=document.getElementById('nuevo-pedido');reveal?.addEventListener('click',()=>{panel.hidden=!panel.hidden;reveal.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)panel.querySelector('select')?.focus()});const eventDate=document.getElementById('fecha_evento_nuevo'),eventTime=document.getElementById('hora_evento_nueva'),delivery=document.getElementById('fecha_hora_entrega_nueva');let automaticDelivery='';const syncDelivery=()=>{if(!eventDate.value||!eventTime.value)return;const [hour,minute]=eventTime.value.split(':').map(Number),next=eventDate.value+'T'+String(Math.max(0,hour-2)).padStart(2,'0')+':'+String(minute).padStart(2,'0');if(!delivery.value||delivery.value===automaticDelivery)delivery.value=next;automaticDelivery=next};eventDate?.addEventListener('change',syncDelivery);eventTime?.addEventListener('change',syncDelivery);const type=document.querySelector('#tipo_id'),total=document.querySelector('#precio_final'),extras=[...document.querySelectorAll('[data-extra-price]')];const calc=()=>{const base=Number(type?.selectedOptions[0]?.dataset.price||0);total.value=(base+extras.filter(x=>x.checked).reduce((sum,x)=>sum+Number(x.dataset.extraPrice),0)).toFixed(2)};type?.addEventListener('change',calc);extras.forEach(x=>x.addEventListener('change',calc));const tabs=[...document.querySelectorAll('[data-order-tab]')],panels=[...document.querySelectorAll('[data-order-panel]')];const show=key=>{tabs.forEach(tab=>{const active=tab.dataset.orderTab===key;tab.classList.toggle('active',active);tab.setAttribute('aria-selected',String(active))});panels.forEach(item=>item.hidden=item.dataset.orderPanel!==key)};tabs.forEach(tab=>tab.addEventListener('click',()=>show(tab.dataset.orderTab)));if(new URLSearchParams(location.search).has('finalizado'))show('finished')})();</script>`;
  const enhancedContent = content
    .replace('<section id="nuevo-pedido" class="card new-order reveal-panel" hidden><h2>Crear nuevo pedido</h2>','<section id="nuevo-pedido" class="card new-order reveal-panel" hidden><div class="reveal-panel-heading"><h2>Crear nuevo pedido</h2><button type="button" class="btn btn-secondary" data-close-new-order>Cerrar</button></div>')
    .replace(`<label>Cliente registrado<select name="cliente_id" required><option value="">Selecciona un cliente</option>${clientOptions}</select></label>`,clientPickerField)
    .replace(`<label>Pastel o postre<select id="tipo_id" name="tipo_id" required><option value="">Selecciona un pastel o postre</option>${invitationOptions}</select></label>`,invitationPickerField)
    .replace(`${invitationPickerField}<fieldset class="wide"><legend>Servicios adicionales</legend>`,`${invitationPickerField}<label>Descuento del paquete<select id="descuento_id" name="descuento_id"><option value="">Sin descuento</option>${discountOptions}</select></label><fieldset class="wide"><legend>Servicios adicionales</legend>`)
    .replace('<label>Costo total (MXN)<input id="precio_final"',`<label class="wide">Notas del pedido<textarea name="notas" rows="4" placeholder="Indicaciones, acuerdos o detalles importantes"></textarea></label><label>Costo total (MXN)<input id="precio_final" readonly`)
    .replace('</label><button class="btn btn-primary">Guardar pedido</button>',`</label><label class="courtesy-option"><input id="cortesia" type="checkbox" name="cortesia" value="1"><span><b>Cortesía</b><small>El pedido se registrará sin costo.</small></span></label><button class="btn btn-primary">Guardar pedido</button>`)
    .replace("const type=document.querySelector('#tipo_id'),total=document.querySelector('#precio_final'),extras=[...document.querySelectorAll('[data-extra-price]')];const calc=()=>{const base=Number(type?.selectedOptions[0]?.dataset.price||0);total.value=(base+extras.filter(x=>x.checked).reduce((sum,x)=>sum+Number(x.dataset.extraPrice),0)).toFixed(2)};type?.addEventListener('change',calc);extras.forEach(x=>x.addEventListener('change',calc));","const type=document.querySelector('#tipo_id'),discount=document.querySelector('#descuento_id'),total=document.querySelector('#precio_final'),courtesy=document.querySelector('#cortesia'),extras=[...document.querySelectorAll('[data-extra-price]')];const calc=()=>{const base=Number(type?.dataset.price||0),option=discount?.selectedOptions[0],value=Number(option?.dataset.discountValue||0),reduction=option?.dataset.discountType==='porcentaje'?base*Math.min(value,100)/100:Math.min(value,base);total.value=courtesy?.checked?'0.00':(Math.max(0,base-reduction)+extras.filter(x=>x.checked).reduce((sum,x)=>sum+Number(x.dataset.extraPrice),0)).toFixed(2)};type?.addEventListener('change',calc);discount?.addEventListener('change',calc);courtesy?.addEventListener('change',()=>{discount.disabled=courtesy.checked;extras.forEach(item=>item.disabled=courtesy.checked);calc()});extras.forEach(x=>x.addEventListener('change',calc));")
    .replace(/<form class="search-form"><input name="actual"[\s\S]*?<\/form>/,currentSearchForm)
    .replace(/<form class="search-form"><input name="finalizado"[\s\S]*?<\/form>/,finishedSearchForm)
    .replace("if(new URLSearchParams(location.search).has('finalizado'))show('finished')","const params=new URLSearchParams(location.search);if(params.has('finalizado')||params.get('tab')==='finished')show('finished')")
    + `<script>(()=>{const panel=document.getElementById('nuevo-pedido'),form=document.querySelector('#nuevo-pedido .order-form'),reveal=document.querySelector('[data-reveal="nuevo-pedido"]'),closeButton=document.querySelector('[data-close-new-order]'),search=document.getElementById('client_search'),clientId=document.getElementById('client_id'),results=document.getElementById('client_search_results'),options=[...document.querySelectorAll('[data-client-option]')];let selectedName='';const close=()=>{results.hidden=true;search.setAttribute('aria-expanded','false')};const filter=()=>{if(search.value!==selectedName){clientId.value='';search.setCustomValidity('Selecciona un cliente de la lista.')}const value=search.value.trim().toLocaleLowerCase('es-MX');let visible=0;options.forEach(option=>{const show=!value||option.dataset.clientFilter.includes(value);option.hidden=!show;if(show)visible++});results.hidden=!visible;search.setAttribute('aria-expanded',String(Boolean(visible)))};search?.addEventListener('input',filter);search?.addEventListener('focus',filter);options.forEach(option=>option.addEventListener('click',()=>{selectedName=option.dataset.clientName;search.value=selectedName;clientId.value=option.dataset.clientId;search.setCustomValidity('');close()}));form?.addEventListener('submit',event=>{if(!clientId.value){event.preventDefault();search.setCustomValidity('Selecciona un cliente de la lista.');search.reportValidity();filter()}});reveal?.addEventListener('click',()=>{if(!panel.hidden)setTimeout(()=>search.focus(),0)});closeButton?.addEventListener('click',()=>{panel.hidden=true;reveal.setAttribute('aria-expanded','false');close();reveal.focus()});document.addEventListener('click',event=>{if(!event.target.closest('.client-picker'))close()})})();</script>`;
  const workflowContent = enhancedContent
    .replace(invitationPickerField,`<label>Fecha de liquidación<input id="fecha_liquidacion_nueva" type="datetime-local" name="fecha_liquidacion" readonly><small>El mismo día, dos horas antes del evento.</small></label>${invitationPickerField}`)
    + `<script>(()=>{const eventDate=document.getElementById('fecha_evento_nuevo'),liquidationDate=document.getElementById('fecha_liquidacion_nueva');const eventTime=document.getElementById('hora_evento_nueva');const sync=()=>{if(!eventDate.value||!eventTime.value){liquidationDate.value='';return}const [h,m]=eventTime.value.split(':').map(Number),minutes=Math.max(0,h*60+m-120);liquidationDate.value=eventDate.value+'T'+String(Math.floor(minutes/60)).padStart(2,'0')+':'+String(minutes%60).padStart(2,'0')};eventDate?.addEventListener('change',sync);eventTime?.addEventListener('change',sync);const form=document.querySelector('#nuevo-pedido .order-form'),search=document.getElementById('invitation_search'),invitationId=document.getElementById('tipo_id'),results=document.getElementById('invitation_search_results'),options=[...document.querySelectorAll('[data-invitation-option]')];let selectedName='';const close=()=>{results.hidden=true;search.setAttribute('aria-expanded','false')};const filter=()=>{if(search.value!==selectedName){invitationId.value='';invitationId.dataset.price='';search.setCustomValidity('Selecciona un pastel o postre de la lista.')}const value=search.value.trim().toLocaleLowerCase('es-MX');let visible=0;options.forEach(option=>{const show=!value||option.dataset.invitationFilter.includes(value);option.hidden=!show;if(show)visible++});results.hidden=!visible;search.setAttribute('aria-expanded',String(Boolean(visible)))};search?.addEventListener('input',filter);search?.addEventListener('focus',filter);options.forEach(option=>option.addEventListener('click',()=>{selectedName=option.dataset.invitationName;search.value=selectedName;invitationId.value=option.dataset.invitationId;invitationId.dataset.price=option.dataset.invitationPrice;search.setCustomValidity('');close();invitationId.dispatchEvent(new Event('change',{bubbles:true}))}));form?.addEventListener('submit',event=>{if(!invitationId.value){event.preventDefault();search.setCustomValidity('Selecciona un pastel o postre de la lista.');search.reportValidity();filter()}});document.addEventListener('click',event=>{if(!event.target.closest('.invitation-picker'))close()})})();</script>`;
  html(res,layout('Pedidos',workflowContent+orderImageUploadScript(),true,await unread()));
}

async function legacyPaymentsPage(req, res, url) {
  if (req.method === 'POST') {
    const form = await formBody(req);
    if (form.get('action') === 'add_payment') {
      const orderId = Number(form.get('pedido_id'));
      const amount = Number(form.get('monto'));
      const method = ['Efectivo','Transferencia','Tarjeta'].includes(form.get('metodo')) ? form.get('metodo') : 'Efectivo';
      const conn = await db().getConnection();
      try {
        await conn.beginTransaction();
        const [[currentOrder]] = orderId > 0 ? await conn.execute('SELECT id,entregado,cancelado FROM pedidos WHERE id=? FOR UPDATE',[orderId]) : [[]];
        if (!currentOrder || Number(currentOrder.entregado) === 1 || Number(currentOrder.cancelado) === 1 || amount <= 0) {
          await conn.rollback();
          return redirect(res,'/admin/pagos.php?error=pedido');
        }
        await conn.execute('INSERT INTO pagos(pedido_id,monto,metodo,fecha_pago) VALUES(?,?,?,?)',[orderId,amount,method,mysqlDateTime(form.get('fecha_pago'))]);
        await conn.commit();
        return redirect(res,'/admin/pagos.php?registrado=1');
      } catch (error) { await conn.rollback(); throw error; } finally { conn.release(); }
    }
  }
  const search = (url.searchParams.get('cliente') || '').trim();
  const rows = await query(`SELECT p.id,p.nombre_evento,p.precio_final,p.entregado,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,COALESCE(p.invitacion_nombre_snapshot,t.nombre) invitacion_nombre,COALESCE(x.pagado,0) pagado
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id LEFT JOIN tipo_pastel t ON t.id=p.tipo_id
    LEFT JOIN (SELECT pedido_id,SUM(monto) pagado FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id
    WHERE COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) LIKE ? ORDER BY p.fecha_creacion DESC`,[`%${search}%`]);
  const currentOrders = await query(`SELECT p.id,p.nombre_evento,p.fecha_evento,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE p.entregado=0 AND p.cancelado=0 ORDER BY COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)),p.fecha_evento`);
  const orderResults = currentOrders.map(r => `<button type="button" class="payment-order-result" data-current-order data-order-id="${r.id}" data-client="${esc(String(r.cliente_nombre).toLocaleLowerCase('es-MX'))}" data-client-name="${esc(r.cliente_nombre)}" data-event="${esc(r.nombre_evento)}" data-event-date="${sqlDate(r.fecha_evento)}"><strong>${esc(r.cliente_nombre)}</strong><span>${esc(r.nombre_evento)}</span></button>`).join('') || '<p class="empty-state">No hay pedidos actuales disponibles.</p>';
  const tableRows = rows.map(r => { const balance=Number(r.precio_final)-Number(r.pagado); const state=balance<=0?'Liquidado':r.entregado?'Entregado con saldo':'Pendiente'; return `<tr><td>${esc(r.nombre_evento)}</td><td>${esc(r.cliente_nombre)}</td><td>${esc(r.invitacion_nombre)}</td><td>${money(r.precio_final)}</td><td>${money(r.pagado)}</td><td><span class="status ${balance<=0?'paid':'pending'}">${state}</span></td><td><a class="btn btn-secondary" href="/admin/ver_pedido.php?id=${r.id}">Ver pedido</a></td></tr>`; }).join('') || '<tr><td colspan="7">No se encontraron pedidos.</td></tr>';
  const notice = url.searchParams.get('registrado') === '1' ? '<p class="success-banner">Pago registrado correctamente.</p>' : url.searchParams.get('error') ? '<p class="error-banner">Solo puedes registrar pagos en pedidos actuales.</p>' : '';
  const content = `<div class="page-heading split"><div><p class="eyebrow">COBRANZA</p><h1>Pagos y liquidación de pedidos</h1></div><button type="button" class="btn btn-primary" data-reveal="registrar-pago">Registrar pago</button></div>${notice}<section id="registrar-pago" class="card reveal-panel" hidden><h2>Registrar pago</h2><form method="POST" class="payment-registration-form"><input type="hidden" name="action" value="add_payment"><input id="pedido_id_pago" type="hidden" name="pedido_id"><label class="payment-order payment-order-picker">Buscar pedido por nombre del cliente<input id="payment_order_search" type="search" placeholder="Escribe el nombre del cliente" autocomplete="off" aria-controls="payment_order_results" aria-expanded="false" required><span class="field-help">Solo aparecen pedidos actuales.</span><span id="payment_order_results" class="payment-order-results" hidden>${orderResults}</span></label><label>Nombre del evento<input id="payment_event_name" readonly disabled></label><label>Fecha del evento<input id="payment_event_date" type="date" readonly disabled></label><label>Monto<input id="payment_amount" type="number" min="0.01" step="0.01" name="monto" disabled required></label><label>Método de pago<select id="payment_method" name="metodo" disabled><option>Efectivo</option><option>Transferencia</option><option>Tarjeta</option></select></label><label>Fecha y hora del pago<input id="fecha_pago_nueva" type="datetime-local" name="fecha_pago" disabled required></label><button id="save_payment_button" class="btn btn-primary" disabled>Guardar pago</button></form></section><div class="card"><form class="search-form"><input name="cliente" value="${esc(search)}" placeholder="Buscar únicamente por nombre del cliente"><button class="btn btn-primary">Buscar cliente</button></form><div class="table-scroll"><table class="data-table"><thead><tr><th>Evento</th><th>Cliente</th><th>Pastel o postre</th><th>Total</th><th>Pagado</th><th>Estado</th><th>Acciones</th></tr></thead><tbody>${tableRows}</tbody></table></div></div><script>(()=>{const reveal=document.querySelector('[data-reveal="registrar-pago"]'),panel=document.getElementById('registrar-pago'),search=document.getElementById('payment_order_search'),results=document.getElementById('payment_order_results'),orders=[...document.querySelectorAll('[data-current-order]')],orderId=document.getElementById('pedido_id_pago'),eventName=document.getElementById('payment_event_name'),eventDate=document.getElementById('payment_event_date'),amount=document.getElementById('payment_amount'),method=document.getElementById('payment_method'),date=document.getElementById('fecha_pago_nueva'),save=document.getElementById('save_payment_button');let selectedClient='';const enable=enabled=>{[eventName,eventDate,amount,method,date,save].forEach(field=>field.disabled=!enabled)};const reset=()=>{orderId.value='';selectedClient='';eventName.value='';eventDate.value='';enable(false)};const filter=()=>{const value=search.value.trim().toLocaleLowerCase('es-MX');if(search.value!==selectedClient)reset();let visible=0;orders.forEach(order=>{const show=!value||order.dataset.client.includes(value);order.hidden=!show;if(show)visible++});results.hidden=!visible;search.setAttribute('aria-expanded',String(Boolean(visible)))};reveal?.addEventListener('click',()=>{panel.hidden=!panel.hidden;reveal.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden)search.focus()});search?.addEventListener('input',filter);search?.addEventListener('focus',filter);orders.forEach(order=>order.addEventListener('click',()=>{selectedClient=order.dataset.clientName;search.value=selectedClient;orderId.value=order.dataset.orderId;eventName.value=order.dataset.event;eventDate.value=order.dataset.eventDate;enable(true);eventName.readOnly=true;eventDate.readOnly=true;const now=new Date(Date.now()-new Date().getTimezoneOffset()*60000);date.value=now.toISOString().slice(0,16);results.hidden=true;search.setAttribute('aria-expanded','false');amount.focus()}));document.addEventListener('click',event=>{if(!event.target.closest('.payment-order-picker')){results.hidden=true;search?.setAttribute('aria-expanded','false')}})})();</script>`;
  const labeledContent = content
    .replace('<form class="search-form"><input name="cliente"','<form class="search-form"><label>Buscar cliente:<input name="cliente"')
    .replace('placeholder="Buscar únicamente por nombre del cliente"><button class="btn btn-primary">Buscar cliente</button>','placeholder="Escribe el nombre del cliente"></label><button class="btn btn-primary">Buscar cliente</button>');
  const paymentContent = labeledContent
    .replace('<section id="registrar-pago" class="card reveal-panel" hidden><h2>Registrar pago</h2>','<section id="registrar-pago" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Registrar pago</h2><button type="button" class="btn btn-secondary" data-close-payment>Cerrar</button></div>')
    + `<script>(()=>{const panel=document.getElementById('registrar-pago'),openButton=document.querySelector('[data-reveal="registrar-pago"]'),closeButton=document.querySelector('[data-close-payment]'),results=document.getElementById('payment_order_results'),search=document.getElementById('payment_order_search');closeButton?.addEventListener('click',()=>{panel.hidden=true;openButton.setAttribute('aria-expanded','false');results.hidden=true;search.setAttribute('aria-expanded','false');openButton.focus()})})();</script>`;
  html(res,layout('Pagos y liquidación',paymentContent,true,await unread()));
}

async function paymentsPage(req, res, url) {
  const pendingSearch = (url.searchParams.get('pendiente') || '').trim();
  const liquidatedSearch = (url.searchParams.get('liquidado') || '').trim();
  const select = `SELECT p.id,p.nombre_evento,p.fecha_evento,p.fecha_liquidacion,p.precio_final,p.entregado,p.cancelado,
    COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,
    COALESCE(p.invitacion_nombre_snapshot,t.nombre) invitacion_nombre,
    COALESCE(x.pagado,0) pagado
    FROM pedidos p
    LEFT JOIN clientes c ON c.id=p.cliente_id
    LEFT JOIN tipo_pastel t ON t.id=p.tipo_id
    LEFT JOIN (SELECT pedido_id,SUM(monto) pagado FROM pagos GROUP BY pedido_id) x ON x.pedido_id=p.id`;
  const pending = await query(`${select}
    WHERE COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) LIKE ? AND p.cancelado=0 AND COALESCE(x.pagado,0)<p.precio_final
    ORDER BY p.fecha_evento IS NULL,p.fecha_evento,p.id`,[`%${pendingSearch}%`]);
  const liquidated = await query(`${select}
    WHERE COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) LIKE ? AND (p.cancelado=1 OR COALESCE(x.pagado,0)>=p.precio_final)
    ORDER BY p.fecha_evento IS NULL,p.fecha_evento,p.id`,[`%${liquidatedSearch}%`]);
  const rows = items => items.map(order => {
    const paid = Number(order.pagado);
    const late = !order.cancelado && paid < Number(order.precio_final) && order.fecha_liquidacion && sqlDate(order.fecha_liquidacion) < sqlDate(new Date());
    const state = order.cancelado ? 'Cancelado' : paid >= Number(order.precio_final) ? 'Liquidado' : late ? 'Pago retrasado' : 'Pendiente';
    return `<article class="order-card"><div><span class="status ${order.cancelado?'cancelled':paid>=Number(order.precio_final)?'paid':'pending'}">${state}</span><h3>${esc(order.cliente_nombre)}</h3><p>${esc(order.nombre_evento)} · ${displayDate(order.fecha_evento)}</p><p>${esc(order.invitacion_nombre)}</p></div><div class="order-money"><strong>${money(paid)}</strong><small>Recibido de ${money(order.cancelado?paid:order.precio_final)}</small></div><div class="quote-actions"><a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${order.id}">Historial de pagos</a></div></article>`;
  }).join('') || '<p>No se encontraron pedidos.</p>';
  const pendingSearchForm = `<form class="search-form"><label>Buscar cliente:<input name="pendiente" value="${esc(pendingSearch)}" placeholder="Escribe el nombre del cliente"></label>${pendingSearch ? '<a class="btn btn-secondary" href="/admin/pagos.php">Descartar</a>' : '<button class="btn btn-secondary">Buscar</button>'}</form>`;
  const liquidatedSearchForm = `<form class="search-form"><input type="hidden" name="tab" value="liquidated"><label>Buscar cliente:<input name="liquidado" value="${esc(liquidatedSearch)}" placeholder="Escribe el nombre del cliente"></label>${liquidatedSearch ? '<a class="btn btn-secondary" href="/admin/pagos.php?tab=liquidated">Descartar</a>' : '<button class="btn btn-secondary">Buscar</button>'}</form>`;
  const content = `<div class="page-heading"><p class="eyebrow">COBRANZA</p><h1>Pagos y liquidaciones de pedidos</h1><p>Consulta los pedidos por fecha del evento y abre su historial para registrar pagos.</p></div><section class="orders-workspace card"><div class="order-view-tabs" role="tablist" aria-label="Estado de liquidación"><button type="button" class="order-view-tab active" role="tab" aria-selected="true" data-payment-tab="pending">PENDIENTES DE PAGO <span>${pending.length}</span></button><button type="button" class="order-view-tab" role="tab" aria-selected="false" data-payment-tab="liquidated">PEDIDOS LIQUIDADOS <span>${liquidated.length}</span></button></div><div class="order-tab-panel" data-payment-panel="pending">${pendingSearchForm}<div class="order-list">${rows(pending)}</div></div><div class="order-tab-panel" data-payment-panel="liquidated" hidden>${liquidatedSearchForm}<div class="order-list">${rows(liquidated)}</div></div></section><script>(()=>{const tabs=[...document.querySelectorAll('[data-payment-tab]')],panels=[...document.querySelectorAll('[data-payment-panel]')];const show=key=>{tabs.forEach(tab=>{const active=tab.dataset.paymentTab===key;tab.classList.toggle('active',active);tab.setAttribute('aria-selected',String(active))});panels.forEach(panel=>panel.hidden=panel.dataset.paymentPanel!==key)};tabs.forEach(tab=>tab.addEventListener('click',()=>show(tab.dataset.paymentTab)));const params=new URLSearchParams(location.search);if(params.get('tab')==='liquidated'||params.has('liquidado'))show('liquidated')})();</script>`;
  html(res,layout('Pagos y liquidaciones de pedidos',content,true,await unread()));
}

function receiptLink(id) {
  return `<a class="btn receipt-primary" href="/admin/comprobante_pago.php?id=${Number(id)}" target="_blank" rel="noopener">Ver Comprobante</a>`;
}

function pesosInWords(amount) {
  const small='cero un dos tres cuatro cinco seis siete ocho nueve diez once doce trece catorce quince dieciséis diecisiete dieciocho diecinueve veinte veintiún veintidós veintitrés veinticuatro veinticinco veintiséis veintisiete veintiocho veintinueve'.split(' ');
  const tens=['','','','treinta','cuarenta','cincuenta','sesenta','setenta','ochenta','noventa'];
  const hundreds=['','ciento','doscientos','trescientos','cuatrocientos','quinientos','seiscientos','setecientos','ochocientos','novecientos'];
  function words(n) {
    if(n<30)return small[n];
    const remainder=(base,separator=' ')=>n%base?separator+words(n%base):'';
    if(n<100)return tens[Math.floor(n/10)]+remainder(10,' y ');
    if(n<1000)return n===100?'cien':hundreds[Math.floor(n/100)]+remainder(100);
    if(n<1_000_000)return (n<2000?'mil':words(Math.floor(n/1000))+' mil')+remainder(1000);
    return (n<2_000_000?'un millón':words(Math.floor(n/1_000_000))+' millones')+remainder(1_000_000);
  }
  const cents=Math.round(Number(amount)*100),pesos=Math.floor(cents/100);
  const noun=pesos===1?' peso':pesos&&pesos%1_000_000===0?' de pesos':' pesos';
  return capitalizeMonth(words(pesos))+noun+' '+String(cents%100).padStart(2,'0')+'/100 MXN';
}

async function paymentReceipt(res,url) {
  const payment=await one('SELECT id,pedido_id,monto,metodo,fecha_pago FROM pagos WHERE id=?',[Number(url.searchParams.get('id'))||0]);
  const order=payment&&await loadOrder(payment.pedido_id);
  if(!order)return send(res,404,'No se encontró el pago.');
  const total=Number(order.precio_final)||0,paid=Number(order.pagado)||0;
  const balance=Number(order.cancelado)?0:Math.max(0,Math.round((total-paid)*100)/100);
  const format=value=>{
    const timestamp=value instanceof Date?localDateTimeInput(value):String(value||'');
    const [,date,time]=timestamp.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})/)||[];
    return displayDeliveryDateTime(date,time);
  };
  const title='Comprobante de pago';
  return writeBrandedPdf(res,title,'Comprobante-'+payment.id+'.pdf',[
    {title:'Pago recibido',highlight:[money(payment.monto),pesosInWords(payment.monto),Number(order.cancelado)?'Pedido cancelado':balance?'Pago parcial':'Pedido liquidado']},
    {title:'Datos del pedido',fields:[['Cliente',order.cliente_nombre],['Evento',order.nombre_evento],['Fecha del evento',displayDate(order.fecha_evento)],['Pastel o postre',order.invitacion_nombre]]},
    {title:'Detalle del pago',columns:['Fecha y hora','Método','Monto (MXN)'],rows:[[format(payment.fecha_pago),payment.metodo,money(payment.monto)]]},
    {title:'Resumen',net:0,kpis:[['TOTAL DEL PEDIDO',money(total)],['TOTAL PAGADO',money(paid)],['SALDO PENDIENTE',money(balance)]]},
    {title:'Gracias por tu compra',lines:balance&&order.fecha_liquidacion?['Fecha límite de liquidación: '+format(order.fecha_liquidacion)]:[]}
  ],true,'Folio #'+payment.id+' · Pedido #'+order.id);
}

async function paymentHistoryPage(req, res, url) {
  const id = Number(url.searchParams.get('id'));
  if (!id) return redirect(res,'/admin/pagos.php');
  if (req.method === 'POST') {
    const form = await formBody(req);
    if (form.get('action') === 'add_payment' || form.get('action') === 'update_payment') {
      const amount = Number(form.get('monto'));
      const method = ['Efectivo','Transferencia','Tarjeta'].includes(form.get('metodo')) ? form.get('metodo') : 'Efectivo';
      const paymentDate = mysqlDateTime(form.get('fecha_pago'));
      const paymentId=Number(form.get('payment_id'));
      const conn = await db().getConnection();
      try {
        await conn.beginTransaction();
        const [[order]] = await conn.execute('SELECT id,entregado,cancelado,precio_final FROM pedidos WHERE id=? FOR UPDATE',[id]);
        if (!order || Number(order.entregado) === 1 || Number(order.cancelado) === 1 || amount <= 0) {
          await conn.rollback();
          return redirect(res,`/admin/historial_pagos.php?id=${id}&error=locked`);
        }
        if(form.get('action')==='update_payment'){
          const [[payment]]=await conn.execute('SELECT id FROM pagos WHERE id=? AND pedido_id=? FOR UPDATE',[paymentId,id]);
          if(!payment){await conn.rollback();return redirect(res,`/admin/historial_pagos.php?id=${id}&error=payment`)}
          const [[otherTotals]]=await conn.execute('SELECT COALESCE(SUM(monto),0) pagado FROM pagos WHERE pedido_id=? AND id<>?',[id,paymentId]);
          if(Number(otherTotals.pagado)+amount>Number(order.precio_final)+0.005){await conn.rollback();return redirect(res,`/admin/historial_pagos.php?id=${id}&error=overpayment`)}
          await conn.execute('UPDATE pagos SET monto=?,metodo=?,fecha_pago=? WHERE id=? AND pedido_id=?',[amount,method,paymentDate,paymentId,id]);
        } else {
          const [[existingTotals]]=await conn.execute('SELECT COALESCE(SUM(monto),0) pagado FROM pagos WHERE pedido_id=?',[id]);
          if(Number(existingTotals.pagado)+amount>Number(order.precio_final)+0.005){await conn.rollback();return redirect(res,`/admin/historial_pagos.php?id=${id}&error=overpayment`)}
          await conn.execute('INSERT INTO pagos(pedido_id,monto,metodo,fecha_pago) VALUES(?,?,?,?)',[id,amount,method,paymentDate]);
        }
        const [[totals]] = await conn.execute('SELECT COALESCE(SUM(monto),0) pagado FROM pagos WHERE pedido_id=?',[id]);
        const [[lastPayment]]=await conn.execute('SELECT MAX(fecha_pago) fecha FROM pagos WHERE pedido_id=?',[id]);
        await conn.execute('UPDATE pedidos SET fecha_liquidado=CASE WHEN ? >= precio_final THEN ? ELSE NULL END WHERE id=?',[Number(totals.pagado),lastPayment.fecha,id]);
        await conn.commit();
        return redirect(res,`/admin/historial_pagos.php?id=${id}&${form.get('action')==='update_payment'?'actualizado':'registrado'}=1`);
      } catch (error) { await conn.rollback(); throw error; } finally { conn.release(); }
    }
  }
  const order = await loadOrder(id);
  if (!order) return redirect(res,'/admin/pagos.php');
  const balance = order.cancelado ? 0 : Math.max(0,Number(order.precio_final)-Number(order.pagado));
  const liquidated = balance <= 0;
  const orderLocked=Boolean(order.entregado||order.cancelado);
  const payments = order.payments.map((payment,index)=>`<tr data-payment-row><td>${order.payments.length-index}</td><td><span data-payment-display>${money(payment.monto)}</span><input form="payment-${payment.id}" type="number" min="0.01" step="0.01" name="monto" value="${Number(payment.monto).toFixed(2)}" disabled hidden required></td><td><span data-payment-display>${esc(payment.metodo)}</span><select form="payment-${payment.id}" name="metodo" disabled hidden>${['Efectivo','Transferencia','Tarjeta'].map(method=>`<option ${method===payment.metodo?'selected':''}>${method}</option>`).join('')}</select></td><td><span data-payment-display>${new Date(payment.fecha_pago).toLocaleString('es-MX',{dateStyle:'long',timeStyle:'short',timeZone:'America/Mexico_City'})}</span><input form="payment-${payment.id}" type="datetime-local" name="fecha_pago" value="${localDateTimeInput(payment.fecha_pago)}" disabled hidden required></td><td><div class="payment-actions">${receiptLink(payment.id)}${orderLocked?(order.cancelado?'Pedido cancelado':'Pedido cerrado'):`<form id="payment-${payment.id}" method="POST"><input type="hidden" name="action" value="update_payment"><input type="hidden" name="payment_id" value="${payment.id}"><div class="edit-actions"><button type="button" class="btn btn-secondary" data-edit-payment>Editar pago</button><button type="button" class="btn btn-secondary" data-cancel-payment hidden>Cancelar</button></div></form>`}</div></td></tr>`).join('') || '<tr><td colspan="5">No hay pagos registrados en este pedido.</td></tr>';
  const errorMessages={locked:'El pedido está cerrado y no acepta cambios hasta que se vuelva a abrir.',overpayment:'El monto excede el saldo disponible del pedido.',payment:'No se encontró el pago que intentas modificar.'};
  const notice = url.searchParams.get('registrado') === '1' ? '<p class="success-banner">Pago registrado correctamente.</p>' : url.searchParams.get('actualizado')==='1'?'<p class="success-banner">Pago actualizado correctamente.</p>':url.searchParams.get('error')?`<p class="error-banner">${esc(errorMessages[url.searchParams.get('error')]||'No fue posible procesar el pago.')}</p>`:'';
  const register = !orderLocked && !liquidated ? `<button type="button" class="btn btn-primary" data-reveal="registrar-pago-pedido">Registrar pago</button>` : '';
  const form = !orderLocked && !liquidated ? `<section id="registrar-pago-pedido" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Registrar pago</h2><button type="button" class="btn btn-secondary" data-close-history-payment>Cerrar</button></div><form method="POST" class="payment-registration-form"><input type="hidden" name="action" value="add_payment"><label>Cliente<input value="${esc(order.cliente_nombre)}" readonly></label><label>Evento<input value="${esc(order.nombre_evento)}" readonly></label><label>Monto<input type="number" min="0.01" max="${balance.toFixed(2)}" step="0.01" name="monto" required></label><label>Método de pago<select name="metodo"><option>Efectivo</option><option>Transferencia</option><option>Tarjeta</option></select></label><label>Fecha y hora del pago<input id="fecha_pago_historial" type="datetime-local" name="fecha_pago" required></label><button class="btn btn-primary">Guardar pago</button></form></section>` : '';
  const paymentState=order.cancelado?'Cancelado':liquidated?'Pedido liquidado':order.entregado?'Pedido cerrado con saldo':'Pendiente de pago';
  const content = `<div class="page-heading split"><div><p class="eyebrow">HISTORIAL DE PAGOS · PEDIDO #${order.id}</p><h1>${esc(order.cliente_nombre)}</h1><p>${esc(order.nombre_evento)} · ${displayDate(order.fecha_evento)}</p></div><div class="button-group"><a class="btn btn-secondary" href="/admin/pagos.php">Volver a pagos</a>${register}</div></div>${notice}<section class="card summary-card payment-summary-card"><h2>Resumen de liquidación</h2><dl><div><dt>Cliente</dt><dd>${esc(order.cliente_nombre)}</dd></div><div><dt>Evento</dt><dd>${esc(order.nombre_evento)}</dd></div><div><dt>Fecha del evento</dt><dd>${displayDate(order.fecha_evento)}</dd></div><div><dt>Pastel o postre</dt><dd>${esc(order.invitacion_nombre)}</dd></div><div><dt>Fecha programada de liquidación</dt><dd>${(order.fecha_liquidacion ? new Date(order.fecha_liquidacion).toLocaleString('es-MX',{dateStyle:'long',timeStyle:'short',timeZone:'UTC'}) : 'Sin fecha')}</dd></div><div><dt>Estado</dt><dd><span class="status ${order.cancelado?'cancelled':liquidated?'paid':'pending'}">${paymentState}</span></dd></div></dl><div class="totals"><span>Total <b>${money(order.cancelado ? order.pagado : order.precio_final)}</b></span><span>Pagado <b>${money(order.pagado)}</b></span><span>Saldo <b>${money(balance)}</b></span></div></section>${form}<section class="card"><h2>Desglose completo de pagos</h2><div class="table-scroll"><table class="data-table"><thead><tr><th>Pago</th><th>Monto</th><th>Método</th><th>Fecha y hora</th></tr></thead><tbody>${payments}</tbody></table></div></section><script>(()=>{const open=document.querySelector('[data-reveal="registrar-pago-pedido"]'),panel=document.getElementById('registrar-pago-pedido'),close=document.querySelector('[data-close-history-payment]'),date=document.getElementById('fecha_pago_historial');open?.addEventListener('click',()=>{panel.hidden=false;const now=new Date(Date.now()-new Date().getTimezoneOffset()*60000);date.value=now.toISOString().slice(0,16);panel.scrollIntoView({behavior:'smooth',block:'start'})});close?.addEventListener('click',()=>{panel.hidden=true;open.focus()})})();</script>`;
  const historyContent = content
    .replace('<a class="btn btn-secondary" href="/admin/pagos.php">Volver a pagos</a>',`<a class="btn btn-secondary" href="/admin/pagos.php">Volver a pagos</a><a class="btn btn-secondary" href="/admin/ver_pedido.php?id=${id}">Ver pedido</a>`)
    .replace('<th>Fecha y hora</th></tr>','<th>Fecha y hora</th><th>Acción</th></tr>')
    .replace("close?.addEventListener('click',()=>{panel.hidden=true;open.focus()})})();</script>","close?.addEventListener('click',()=>{panel.hidden=true;open.focus()});if(new URLSearchParams(location.search).get('registrar')==='1')open?.click()})();</script>");
  const editPaymentScript=`<script>(()=>{document.querySelectorAll('[data-edit-payment]').forEach(button=>button.addEventListener('click',()=>{const row=button.closest('[data-payment-row]'),fields=[...row.querySelectorAll('[form^="payment-"]')].filter(field=>!field.matches('form'));row.querySelectorAll('[data-payment-display]').forEach(item=>item.hidden=true);fields.forEach(field=>{field.hidden=false;field.disabled=false});button.textContent='Guardar cambios';button.classList.replace('btn-secondary','btn-primary');const cancel=row.querySelector('[data-cancel-payment]');cancel.hidden=false;cancel.onclick=()=>location.reload();button.onclick=()=>button.form.requestSubmit()}))})();</script>`;
  html(res,layout(`Historial de pagos #${id}`,historyContent+editPaymentScript,true,await unread()));
}

async function loadOrder(id) {
  const order = await one(`SELECT p.*,
    COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,
    COALESCE(p.cliente_email_snapshot,c.email) email,
    COALESCE(p.cliente_telefono_snapshot,c.telefono) telefono,
    COALESCE(p.invitacion_nombre_snapshot,t.nombre) invitacion_nombre,
    COALESCE(p.invitacion_descripcion_snapshot,t.caracteristicas) caracteristicas,
    COALESCE((SELECT SUM(monto) FROM pagos WHERE pedido_id=p.id),0) pagado
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id LEFT JOIN tipo_pastel t ON t.id=p.tipo_id WHERE p.id=?`,[id]);
  if (!order) return null;
  order.services = await query(`SELECT ps.servicio_id id,COALESCE(ps.servicio_nombre_snapshot,s.nombre) nombre,COALESCE(ps.servicio_precio_snapshot,s.precio) precio,COALESCE(ps.servicio_descripcion_snapshot,s.descripcion) descripcion
    FROM pedido_servicios ps LEFT JOIN servicios_adicionales s ON s.id=ps.servicio_id
    WHERE ps.pedido_id=? ORDER BY COALESCE(ps.servicio_nombre_snapshot,s.nombre)`,[id]);
  order.payments = await query('SELECT * FROM pagos WHERE pedido_id=? ORDER BY fecha_pago DESC',[id]);
  return order;
}

async function orderDetail(req, res, url) {
  const id = Number(url.searchParams.get('id'));
  if (!id) return redirect(res,'/admin/pedidos.php');
  if (req.method === 'POST') {
    const form = await formBody(req);
    const action = form.get('action');
    if (action === 'save_design') {
      const design=orderDesignImage(form);
      if (design) await query('UPDATE pedidos SET diseno_imagen=?,diseno_imagen_mime=?,diseno_imagen_nombre=? WHERE id=?',[design.data,design.mime,design.name,id]);
      return redirect(res,`/admin/ver_pedido.php?id=${id}`);
    } else if (action === 'save_order') {
      const conn = await db().getConnection();
      try {
        await conn.beginTransaction();
        const [[currentOrder]] = await conn.execute('SELECT entregado,cancelado FROM pedidos WHERE id=? FOR UPDATE',[id]);
        if (!currentOrder || Number(currentOrder.entregado) === 1 || Number(currentOrder.cancelado) === 1) {
          await conn.rollback();
          return redirect(res,`/admin/ver_pedido.php?id=${id}&error=closed`);
        }
        const clientId = Number(form.get('cliente_id'));
        const invitationId = Number(form.get('tipo_id'));
        const courtesy = form.get('cortesia') === '1';
        const discountId = Number(form.get('descuento_id')) || null;
        const [[client]] = await conn.execute('SELECT CONCAT_WS(\' \',nombre,apellidos) nombre,email,telefono FROM clientes WHERE id=?',[clientId]);
        const [[invitation]] = await conn.execute('SELECT nombre,precio_base,caracteristicas FROM tipo_pastel WHERE id=?',[invitationId]);
        const [[discount]] = discountId ? await conn.execute('SELECT id,nombre,tipo,valor FROM descuentos WHERE id=? AND activo=1',[discountId]) : [[null]];
        if (!client || !invitation) throw new Error('Cliente o pastel/postre inválidos');
        if(discountId&&!discount)throw new Error('Descuento inválido');
        const chosenServices=[];
        for (const serviceId of form.getAll('servicios')) {
          const [[service]] = await conn.execute('SELECT nombre,precio,descripcion FROM servicios_adicionales WHERE id=?',[Number(serviceId)]);
          if (!service) throw new Error('Servicio adicional inválido');
          chosenServices.push({id:Number(serviceId),...service});
        }
        const discountAmount=discountAmountForPackage(discount,invitation.precio_base);
        const calculatedPrice=Math.max(0,Number(invitation.precio_base)-discountAmount+chosenServices.reduce((sum,item)=>sum+Number(item.precio),0));
        const finalPrice=courtesy?0:calculatedPrice;
        const delivery=deliveryParts(form.get('fecha_hora_entrega'),form.get('fecha_evento'),form.get('hora_evento'));
        const designImage=orderDesignImage(form);
        await conn.execute(`UPDATE pedidos SET
          cliente_id=?,tipo_id=?,nombre_evento=?,fecha_evento=?,fecha_entrega=?,hora_entrega=?,fecha_liquidacion=?,hora_evento=?,precio_final=?,
          cliente_nombre_snapshot=?,cliente_email_snapshot=?,cliente_telefono_snapshot=?,
          invitacion_nombre_snapshot=?,invitacion_descripcion_snapshot=?,invitacion_precio_snapshot=?,notas=?,cortesia=?,
          descuento_id=?,descuento_nombre_snapshot=?,descuento_tipo_snapshot=?,descuento_valor_snapshot=?,descuento_monto_snapshot=?,
          diseno_imagen=COALESCE(?,diseno_imagen),diseno_imagen_mime=COALESCE(?,diseno_imagen_mime),diseno_imagen_nombre=COALESCE(?,diseno_imagen_nombre)
          WHERE id=? AND entregado=0 AND cancelado=0`,[
          clientId,invitationId,form.get('nombre_evento'),form.get('fecha_evento')||null,delivery.date,delivery.time,
          liquidationDeadline(form.get('fecha_evento'),form.get('hora_evento')),
          form.get('hora_evento')||null,finalPrice,client.nombre,client.email,client.telefono,
          invitation.nombre,invitation.caracteristicas,invitation.precio_base,String(form.get('notas')||'').trim()||null,courtesy?1:0,
          discount?.id||null,discount?.nombre||null,discount?.tipo||null,discount?.valor||null,discountAmount,
          designImage?.data||null,designImage?.mime||null,designImage?.name||null,id
        ]);
        await conn.execute('DELETE FROM pedido_servicios WHERE pedido_id=?',[id]);
        for (const service of chosenServices) {
          await conn.execute('INSERT INTO pedido_servicios(pedido_id,servicio_id,servicio_nombre_snapshot,servicio_precio_snapshot,servicio_descripcion_snapshot) VALUES(?,?,?,?,?)',[id,service.id,service.nombre,service.precio,service.descripcion]);
        }
        await conn.execute(`UPDATE pedidos p
          LEFT JOIN (SELECT pedido_id,SUM(monto) pagado,MAX(fecha_pago) ultimo_pago FROM pagos WHERE pedido_id=? GROUP BY pedido_id) x ON x.pedido_id=p.id
          SET p.fecha_liquidado=CASE WHEN COALESCE(x.pagado,0)>=p.precio_final THEN COALESCE(p.fecha_liquidado,x.ultimo_pago,NOW()) ELSE NULL END
          WHERE p.id=?`,[id,id]);
        await conn.commit();
      } catch(error) { await conn.rollback(); throw error; } finally { conn.release(); }
    } else if (action === 'complete_form' || action === 'complete_invitation') {
      const conn = await db().getConnection();
      try {
        await conn.beginTransaction();
        const [[currentOrder]] = await conn.execute('SELECT entregado,cancelado,formulario_completado,invitacion_entregada FROM pedidos WHERE id=? FOR UPDATE',[id]);
        if (!currentOrder || Number(currentOrder.entregado) === 1 || Number(currentOrder.cancelado) === 1) {
          await conn.rollback();
          return redirect(res,`/admin/ver_pedido.php?id=${id}&error=closed`);
        }
        if (action === 'complete_form') {
          await conn.execute('UPDATE pedidos SET formulario_completado=1,fecha_formulario_completado=COALESCE(fecha_formulario_completado,NOW()) WHERE id=?',[id]);
        } else {
          if (!Number(currentOrder.formulario_completado)) {
            await conn.rollback();
            return redirect(res,`/admin/ver_pedido.php?id=${id}&error=form_required`);
          }
          await conn.execute('UPDATE pedidos SET invitacion_entregada=1,fecha_invitacion_entregada=COALESCE(fecha_invitacion_entregada,NOW()) WHERE id=?',[id]);
        }
        await conn.commit();
      } catch(error) { await conn.rollback(); throw error; } finally { conn.release(); }
    } else if (action === 'cancel_order') {
      const reason=String(form.get('motivo_cancelacion')||'').trim();
      const conn=await db().getConnection();
      try {
        await conn.beginTransaction();
        const [[currentOrder]]=await conn.execute('SELECT entregado,cancelado FROM pedidos WHERE id=? FOR UPDATE',[id]);
        if(!currentOrder||Number(currentOrder.entregado)===1||Number(currentOrder.cancelado)===1){await conn.rollback();return redirect(res,`/admin/ver_pedido.php?id=${id}&error=closed`)}
        const [[paymentTotals]]=await conn.execute('SELECT COALESCE(SUM(monto),0) pagado FROM pagos WHERE pedido_id=?',[id]);
        const paid=Number(paymentTotals.pagado||0);
        const resolution=paid>0&&['reembolso','retenido'].includes(String(form.get('resolucion_anticipo')))?String(form.get('resolucion_anticipo')):'sin_anticipo';
        if(!reason||reason.length<5){await conn.rollback();return redirect(res,`/admin/ver_pedido.php?id=${id}&error=cancel_reason`)}
        if(paid>0&&resolution==='sin_anticipo'){await conn.rollback();return redirect(res,`/admin/ver_pedido.php?id=${id}&error=cancel_resolution`)}
        await conn.execute(`UPDATE pedidos SET cancelado=1,fecha_cancelacion=NOW(),motivo_cancelacion=?,resolucion_anticipo=?,monto_anticipo_cancelacion=? WHERE id=?`,[reason,resolution,paid,id]);
        await conn.commit();
      } catch(error){await conn.rollback();throw error} finally {conn.release()}
    } else if (action === 'toggle_delivery') {
      await query('UPDATE pedidos SET entregado=?,fecha_entrega_real=? WHERE id=? AND cancelado=0',[form.get('entregado')==='1'?1:0,form.get('entregado')==='1'?new Date():null,id]);
    }
    return redirect(res,`/admin/ver_pedido.php?id=${id}`);
  }
  const order = await loadOrder(id);
  if (!order) return html(res,layout('Pedido no encontrado','<div class="card"><h1>Pedido no encontrado</h1></div>',true),404);
  const clients = await query('SELECT id,CONCAT_WS(\' \',nombre,apellidos) nombre FROM clientes ORDER BY nombre');
  const invitations = await query('SELECT id,nombre,precio_base FROM tipo_pastel ORDER BY nombre');
  const allExtras = await query('SELECT id,nombre,precio,descripcion FROM servicios_adicionales ORDER BY nombre');
  const allDiscounts = await query('SELECT id,nombre,tipo,valor FROM descuentos WHERE activo=1 OR id=? ORDER BY activo DESC,nombre',[Number(order.descuento_id)||0]);
  const selected = new Set(order.services.map(x=>Number(x.id)));
  const clientOptions = clients.map(c=>`<option value="${c.id}" ${Number(c.id)===Number(order.cliente_id)?'selected':''}>${esc(c.nombre)}</option>`).join('');
  const invitationOptions = invitations.map(i=>`<option value="${i.id}" data-price="${Number(i.precio_base)}" ${Number(i.id)===Number(order.tipo_id)?'selected':''}>${esc(i.nombre)}</option>`).join('');
  const extras = allExtras.map(x=>`<label class="check-option"><input type="checkbox" name="servicios" value="${x.id}" data-extra-price="${Number(x.precio)}" ${selected.has(Number(x.id))?'checked':''}><span>${esc(x.nombre)} <small>${money(x.precio)}${x.descripcion?` · ${esc(x.descripcion)}`:''}</small></span></label>`).join('');
  const discountOptions=allDiscounts.map(x=>`<option value="${x.id}" data-discount-type="${x.tipo}" data-discount-value="${Number(x.valor)}" ${Number(x.id)===Number(order.descuento_id)?'selected':''}>${esc(x.nombre)} - ${x.tipo==='porcentaje'?`${Number(x.valor)}%`:money(x.valor)}</option>`).join('');
  const paymentRows = order.payments.map(p=>`<div class="payment-row payment-row-readonly"><strong data-payment-label="Monto">${money(p.monto)}</strong><span data-payment-label="Método">${esc(p.metodo)}</span><time data-payment-label="Fecha y hora">${new Date(p.fecha_pago).toLocaleString('es-MX',{dateStyle:'medium',timeStyle:'short',timeZone:'America/Mexico_City'})}</time><div class="payment-receipt-action">${receiptLink(p.id)}</div></div>`).join('') || '<p>No hay pagos registrados.</p>';
  const balance = Math.max(0,Number(order.precio_final)-Number(order.pagado));
  const depositPaid = Number(order.precio_final)===0 || Number(order.pagado)>0;
  const workflowStatus = `<div class="workflow-status-grid"><article class="workflow-status ${depositPaid?'is-complete':'is-pending'}"><div class="workflow-status-heading"><span class="workflow-status-icon">${depositPaid?'✓':'1'}</span><span><small>PASO 1</small><b>Anticipo</b></span></div><strong>${depositPaid?'Pagado':'Pendiente'}</strong><a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${id}">${depositPaid?'Ver pagos':'Registrar anticipo'}</a></article><article class="workflow-status ${order.formulario_completado?'is-complete':'is-pending'}"><div class="workflow-status-heading"><span class="workflow-status-icon">${order.formulario_completado?'✓':'2'}</span><span><small>PASO 2</small><b>Pedido listo para entrega</b></span></div><strong>${order.formulario_completado?'Listo':'Pendiente'}</strong>${!order.entregado&&!order.formulario_completado?'<form method="POST"><input type="hidden" name="action" value="complete_form"><button class="btn btn-secondary">Pedido terminado</button></form>':''}</article><article class="workflow-status ${order.invitacion_entregada?'is-complete':order.formulario_completado?'is-pending':'is-waiting'}"><div class="workflow-status-heading"><span class="workflow-status-icon">${order.invitacion_entregada?'✓':'3'}</span><span><small>PASO 3</small><b>Pastel/Postre Entregado</b></span></div><strong>${order.invitacion_entregada?'Entregado':order.formulario_completado?'Pendiente':'En espera'}</strong>${!order.entregado&&order.formulario_completado&&!order.invitacion_entregada?'<form method="POST"><input type="hidden" name="action" value="complete_invitation"><button class="btn btn-secondary">Marcar entregado</button></form>':''}</article><article class="workflow-status ${balance<=0?'is-complete':order.invitacion_entregada?'is-pending':'is-waiting'}"><div class="workflow-status-heading"><span class="workflow-status-icon">${balance<=0?'✓':'4'}</span><span><small>PASO 4</small><b>Liquidación del pedido</b></span></div><strong>${balance<=0?'Pagado':order.invitacion_entregada?'Pendiente':'En espera'}</strong><a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${id}">Historial de pagos</a></article></div>`;
  const paymentActions = `<div class="workflow-payment-actions"><a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${id}">Historial de pagos</a>${!order.entregado&&balance>0?`<a class="btn btn-primary" href="/admin/historial_pagos.php?id=${id}&registrar=1">Registrar pago</a>`:''}</div>`;
  const compactWorkflowStatus = workflowStatus.replace(`<a class="btn btn-secondary" href="/admin/historial_pagos.php?id=${id}">Historial de pagos</a>`,paymentActions);
  const cancellationResolution=order.resolucion_anticipo==='reembolso'?'Reembolsar anticipo':order.resolucion_anticipo==='retenido'?'Conservar anticipo íntegro':'Sin anticipo registrado';
  const cancellationSummary=order.cancelado?`<section class="order-cancellation-summary"><span class="status cancelled">Pedido cancelado</span><dl><div><dt>Fecha de cancelación</dt><dd>${new Date(order.fecha_cancelacion).toLocaleString('es-MX',{dateStyle:'long',timeStyle:'short',timeZone:'America/Mexico_City'})}</dd></div><div><dt>Motivo</dt><dd>${esc(order.motivo_cancelacion)}</dd></div><div><dt>Resolución del anticipo</dt><dd>${cancellationResolution}</dd></div><div><dt>Anticipo registrado</dt><dd>${money(order.monto_anticipo_cancelacion)}</dd></div></dl></section>`:'';
  const designPreview = order.diseno_imagen ? `<section class="order-design-card"><div><h3>Diseño del pastel</h3><small>${esc(order.diseno_imagen_nombre||'Imagen del diseño')}</small></div><button type="button" class="order-design-thumbnail" data-open-design aria-label="Ampliar diseño del pastel"><img src="/admin/diseno_pedido.php?id=${id}" alt="Diseño del pastel para ${esc(order.nombre_evento||'el pedido')}"><span>Ver imagen completa</span></button></section><dialog id="order-design-dialog" class="image-lightbox"><button type="button" class="image-lightbox-close" data-close-design aria-label="Cerrar imagen">×</button><img src="/admin/diseno_pedido.php?id=${id}" alt="Diseño ampliado del pastel para ${esc(order.nombre_evento||'el pedido')}"></dialog>` : '<section class="order-design-card empty"><h3>Diseño del pastel</h3><p>No se ha cargado una foto del diseño.</p></section>';
  const summaryActions=order.cancelado?'<span class="status cancelled">Pedido cancelado</span>':`<form method="POST"><input type="hidden" name="action" value="toggle_delivery"><input type="hidden" name="entregado" value="${order.entregado?0:1}"><button class="btn ${order.entregado?'btn-secondary':'btn-primary'}">${order.entregado?'Reabrir pedido':'Cerrar pedido'}</button></form>${order.entregado?'':'<button type="button" class="btn btn-secondary" data-reveal="editar-pedido">Editar pedido</button><button type="button" class="btn btn-danger" data-open-cancel>Cancelar el pedido</button>'}`;
  const cancellationDialog=!order.entregado&&!order.cancelado?`<dialog id="cancel-order-dialog" class="cancel-order-dialog"><form method="POST"><input type="hidden" name="action" value="cancel_order"><div class="dialog-heading"><div><p class="eyebrow">CANCELACIÓN</p><h2>Cancelar el pedido</h2></div><button type="button" class="dialog-close" data-close-cancel aria-label="Cerrar">×</button></div><p>El pedido pasará a finalizados y conservará todo su historial.</p><label>Razón de la cancelación<textarea name="motivo_cancelacion" rows="4" minlength="5" required placeholder="Explica por qué se cancela el pedido"></textarea></label>${Number(order.pagado)>0?`<fieldset><legend>¿Qué ocurrirá con el anticipo de ${money(order.pagado)}?</legend><label class="check-option"><input type="radio" name="resolucion_anticipo" value="reembolso" required><span><b>Reembolsar anticipo</b><small>Se devolverá al cliente el anticipo registrado.</small></span></label><label class="check-option"><input type="radio" name="resolucion_anticipo" value="retenido" required><span><b>Conservar anticipo íntegro</b><small>El negocio conservará el anticipo completo.</small></span></label></fieldset>`:'<p class="info-banner">Este pedido no tiene anticipo registrado.</p>'}<div class="dialog-actions"><button type="button" class="btn btn-secondary" data-close-cancel>No cancelar</button><button class="btn btn-danger">Confirmar cancelación</button></div></form></dialog>`:'';
  const content = `<div class="page-heading split"><div><p class="eyebrow">PEDIDO #${order.id}</p><h1>${esc(order.nombre_evento || 'Evento')}</h1><p>${esc(order.cliente_nombre)} · ${esc(order.invitacion_nombre)}</p></div><div class="button-group"><a class="btn btn-secondary" href="/admin/pedido_pdf.php?id=${id}">Descargar pedido PDF</a><a class="btn btn-secondary" href="/admin/pagos_pdf.php?id=${id}">Descargar pagos PDF</a></div></div><div class="detail-grid single"><section class="card summary-card"><h2>Información completa</h2><dl><div><dt>Cliente</dt><dd>${esc(order.cliente_nombre)}</dd></div><div><dt>Correo</dt><dd>${esc(order.email)}</dd></div><div><dt>Teléfono</dt><dd>${esc(order.telefono)}</dd></div><div><dt>Evento</dt><dd>${esc(order.nombre_evento)}</dd></div><div><dt>Pastel o postre</dt><dd>${esc(order.invitacion_nombre)}</dd></div><div><dt>Descripción</dt><dd>${esc(order.caracteristicas) || 'Sin descripción'}</dd></div><div><dt>Fecha del evento</dt><dd>${displayDate(order.fecha_evento)}</dd></div><div><dt>Fecha y hora de entrega</dt><dd>${displayDeliveryDateTime(order.fecha_entrega,order.hora_entrega)}</dd></div><div><dt>Servicios adicionales</dt><dd>${order.services.map(x=>esc(x.nombre)).join(', ') || 'Ninguno'}</dd></div></dl><div class="totals"><span>Total <b>${money(order.precio_final)}</b></span><span>Pagado <b>${money(order.pagado)}</b></span><span>Saldo <b>${money(balance)}</b></span></div><div class="summary-actions">${summaryActions}</div></section></div>${cancellationDialog}<section id="editar-pedido" class="card reveal-panel" hidden><h2>Editar pedido</h2><form method="POST" class="order-form compact order-image-form"><input type="hidden" name="action" value="save_order"><label>Cliente<select name="cliente_id">${clientOptions}</select></label><label>Evento<input name="nombre_evento" value="${esc(order.nombre_evento)}" required></label><label>Fecha del evento<input id="fecha_evento_editar" type="date" name="fecha_evento" value="${sqlDate(order.fecha_evento)}" required></label><label>Hora del evento<input id="hora_evento_editar" type="time" name="hora_evento" value="${String(order.hora_evento||'').slice(0,5)}" required></label><label>Fecha y hora de entrega<input id="fecha_hora_entrega_editar" type="datetime-local" name="fecha_hora_entrega" value="${deliveryDateTimeInput(order.fecha_entrega,order.hora_entrega)}" required><small>Debe ser el mismo día del evento y normalmente dos horas antes.</small></label><label>Pastel o postre<select name="tipo_id">${invitationOptions}</select></label><label class="wide order-design-upload">${order.diseno_imagen?'Reemplazar foto del diseño':'Foto del diseño del pastel'}<input type="file" accept="image/*" data-order-design-file><input type="hidden" name="diseno_imagen_data" data-order-design-data><input type="hidden" name="diseno_imagen_nombre" data-order-design-name><small>Acepta cualquier formato de imagen compatible, máximo 3 MB.</small><img data-order-design-preview src="${order.diseno_imagen?`/admin/diseno_pedido.php?id=${id}`:''}" alt="Vista previa del diseño" ${order.diseno_imagen?'':'hidden'}></label><fieldset class="wide"><legend>Servicios adicionales</legend><div class="check-grid">${extras}</div></fieldset><label>Costo total<input type="number" min="0" step="0.01" name="precio_final" value="${Number(order.precio_final).toFixed(2)}"></label><button class="btn btn-primary">Guardar pedido</button></form></section><section class="card"><h2>Historial de pagos</h2>${order.payments.length?'<div class="payment-head payment-head-readonly"><span>Monto</span><span>Método</span><span>Fecha y hora</span><span>Acción</span></div>':''}<div class="payment-list">${paymentRows}</div></section><script>(()=>{const button=document.querySelector('[data-reveal="editar-pedido"]'),panel=document.getElementById('editar-pedido');button?.addEventListener('click',()=>{panel.hidden=!panel.hidden;button.textContent=panel.hidden?'Editar pedido':'Ocultar edición';button.setAttribute('aria-expanded',String(!panel.hidden));if(!panel.hidden){panel.scrollIntoView({behavior:'smooth',block:'start'});panel.querySelector('select')?.focus()}});const imageDialog=document.getElementById('order-design-dialog');document.querySelector('[data-open-design]')?.addEventListener('click',()=>imageDialog?.showModal());document.querySelector('[data-close-design]')?.addEventListener('click',()=>imageDialog?.close());imageDialog?.addEventListener('click',event=>{if(event.target===imageDialog)imageDialog.close()});const cancelDialog=document.getElementById('cancel-order-dialog');document.querySelector('[data-open-cancel]')?.addEventListener('click',()=>cancelDialog?.showModal());document.querySelectorAll('[data-close-cancel]').forEach(item=>item.addEventListener('click',()=>cancelDialog?.close()));cancelDialog?.addEventListener('click',event=>{if(event.target===cancelDialog)cancelDialog.close()})})();</script>`;
  const workflowContent = content
    .replace('<div class="button-group"><a class="btn btn-secondary" href="/admin/pedido_pdf.php',`<div class="button-group"><a class="btn btn-secondary" href="/admin/pedidos.php">Regresar</a><a class="btn btn-secondary" href="/admin/pedido_pdf.php`)
    .replace('>Descargar pedido PDF</a>','>Descargar Pedido</a>')
    .replace('>Descargar pagos PDF</a>','>Descargar desglose de pagos</a>')
    .replace('<div><dt>Servicios adicionales</dt>',`<div><dt>Fecha programada de liquidación</dt><dd>${(order.fecha_liquidacion ? new Date(order.fecha_liquidacion).toLocaleString('es-MX',{dateStyle:'long',timeStyle:'short',timeZone:'UTC'}) : 'Sin fecha')}</dd></div><div><dt>Servicios adicionales</dt>`)
    .replace('<div><dt>Descripción</dt><dd>',`<div><dt>Descripción</dt><dd class="order-description">`)
    .replace('</dd></div></dl><div class="totals">',`</dd></div><div><dt>Descuento del paquete</dt><dd>${order.descuento_nombre_snapshot?`${esc(order.descuento_nombre_snapshot)} (-${money(order.descuento_monto_snapshot)})`:'Sin descuento'}</dd></div><div><dt>Notas</dt><dd class="order-notes">${esc(order.notas)||'Sin notas registradas.'}</dd></div></dl><div class="totals">`)
    .replace('<div class="totals">',`${designPreview}${order.cancelado?cancellationSummary:compactWorkflowStatus}<div class="totals">`)
    .replace('<label>Pastel o postre<select name="tipo_id">',`<label>Fecha de liquidación<input type="date" name="fecha_liquidacion" value="${sqlDate(order.fecha_liquidacion)}" required></label><label>Pastel o postre<select name="tipo_id" id="edit_tipo_id">`)
    .replace('</select></label><fieldset class="wide"><legend>Servicios adicionales</legend>',`</select></label><label>Descuento del paquete<select name="descuento_id" id="edit_descuento_id"><option value="">Sin descuento</option>${discountOptions}</select></label><fieldset class="wide"><legend>Servicios adicionales</legend>`)
    .replace('<label>Costo total (MXN)<input type="number"',`<label class="wide">Notas del pedido<textarea name="notas" rows="4">${esc(order.notas||'')}</textarea></label><label>Costo total (MXN)<input type="number" readonly`)
    .replace('</label><button class="btn btn-primary">Guardar pedido</button>',`</label><label class="courtesy-option"><input id="edit_cortesia" type="checkbox" name="cortesia" value="1" ${Number(order.cortesia)===1?'checked':''}><span><b>Cortesía</b><small>El pedido se registrará sin costo.</small></span></label><button class="btn btn-primary">Guardar pedido</button>`)
    .replace('<div><dt>Descuento del paquete</dt>',`<div><dt>Tipo de pedido</dt><dd>${Number(order.cortesia)===1?'Pastel o postre de cortesía':'Pedido con costo'}</dd></div><div><dt>Descuento del paquete</dt>`);
  const closedContent = order.entregado || order.cancelado
    ? workflowContent
        .replace('<button type="button" class="btn btn-secondary" data-reveal="editar-pedido">Editar pedido</button>','')
        .replace(/<section id="editar-pedido"[\s\S]*?<\/section>(?=<section class="card"><h2>Historial de pagos<\/h2>)/,'')
    : workflowContent;
  const errorNotice = url.searchParams.get('error') === 'closed'
    ? '<p class="error-banner">El pedido está cerrado. Debes reabrirlo antes de modificarlo.</p>'
    : url.searchParams.get('error') === 'form_required' ? '<p class="error-banner">Primero debes marcar el pedido como listo para entrega.</p>'
    : url.searchParams.get('error') === 'cancel_reason' ? '<p class="error-banner">Escribe una razón de cancelación de al menos cinco caracteres.</p>'
    : url.searchParams.get('error') === 'cancel_resolution' ? '<p class="error-banner">Indica si el anticipo será reembolsado o conservado íntegramente.</p>' : '';
  const taskNotice = url.searchParams.get('task') === 'form' && !order.formulario_completado
    ? '<p class="task-banner">Tarea pendiente: termina el pedido y márcalo como listo para entrega.</p>'
    : url.searchParams.get('task') === 'delivery' && !order.invitacion_entregada ? '<p class="task-banner">Tarea pendiente: marca el pastel o postre como entregado.</p>' : '';
  const lockNotice = `${errorNotice}${taskNotice}${order.cancelado?'<p class="cancel-banner">Pedido cancelado: se conserva su información y su historial de pagos.</p>':order.entregado ? '<p class="success-banner">Pedido cerrado: la información y los pagos están protegidos contra modificaciones.</p>' : ''}`;
  const uploadClosedDesign = (order.entregado || order.cancelado) && !order.diseno_imagen
    ? '<form class="order-form order-image-form" method="POST"><input type="hidden" name="action" value="save_design"><label>Foto del diseño<input type="file" accept="image/*" data-order-design-file required><input type="hidden" name="diseno_imagen_data" data-order-design-data><input type="hidden" name="diseno_imagen_nombre" data-order-design-name><img data-order-design-preview alt="Vista previa del diseño" hidden></label><button class="btn receipt-primary">Adjuntar foto</button></form>'
    : '';
  const contentWithEventTime = closedContent
    .replace('<p>No se ha cargado una foto del diseño.</p>',uploadClosedDesign || '<p>No se ha cargado una foto del diseño.</p>')
    .replace('<div class="detail-grid single">',`${lockNotice}<div class="detail-grid single">`)
    .replace(`<div><dt>Fecha del evento</dt><dd>${displayDate(order.fecha_evento)}</dd></div>`,`<div><dt>Fecha y hora del evento</dt><dd>${displayDate(order.fecha_evento)} · ${displayTime(order.hora_evento)}</dd></div>`);
  const editPricingScript=order.entregado||order.cancelado?'':`<script>(()=>{const type=document.getElementById('edit_tipo_id'),discount=document.getElementById('edit_descuento_id'),courtesy=document.getElementById('edit_cortesia'),total=document.querySelector('#editar-pedido [name="precio_final"]'),extras=[...document.querySelectorAll('#editar-pedido [data-extra-price]')];const calc=()=>{const base=Number(type?.selectedOptions[0]?.dataset.price||0),option=discount?.selectedOptions[0],value=Number(option?.dataset.discountValue||0),reduction=option?.dataset.discountType==='porcentaje'?base*Math.min(value,100)/100:Math.min(value,base);if(total)total.value=courtesy?.checked?'0.00':(Math.max(0,base-reduction)+extras.filter(x=>x.checked).reduce((sum,x)=>sum+Number(x.dataset.extraPrice),0)).toFixed(2)};const sync=()=>{if(!courtesy)return calc();if(discount)discount.disabled=courtesy.checked;extras.forEach(item=>item.disabled=courtesy.checked);calc()};type?.addEventListener('change',calc);discount?.addEventListener('change',calc);courtesy?.addEventListener('change',sync);extras.forEach(x=>x.addEventListener('change',calc));sync()})();</script>`;
  const editDeliveryScript=order.entregado?'':`<script>(()=>{const date=document.getElementById('fecha_evento_editar'),time=document.getElementById('hora_evento_editar'),delivery=document.getElementById('fecha_hora_entrega_editar');let previousDate=date?.value,previousTime=time?.value;const sync=()=>{if(!date.value||!time.value)return;const [hour,minute]=time.value.split(':').map(Number);delivery.value=date.value+'T'+String(Math.max(0,hour-2)).padStart(2,'0')+':'+String(minute).padStart(2,'0');previousDate=date.value;previousTime=time.value};date?.addEventListener('change',sync);time?.addEventListener('change',sync)})();</script>`;
  html(res,layout(`Pedido #${id}`,contentWithEventTime+editPricingScript+editDeliveryScript+orderImageUploadScript(),true,await unread()));
}

async function notificationsPage(req, res) {
  await syncReminders();
  if (req.method === 'POST') {
    const form = await formBody(req);
    if (form.get('action') === 'read_all') await query("UPDATE notificaciones SET leida=1,fecha_leida=NOW() WHERE leida=0 AND tipo IN ('entrega','pago','pago_retrasado')");
    return redirect(res,'/admin/notificaciones.php');
  }
  const rows = await query("SELECT n.*,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,p.nombre_evento FROM notificaciones n LEFT JOIN pedidos p ON p.id=n.pedido_id LEFT JOIN clientes c ON c.id=p.cliente_id WHERE n.tipo IN ('entrega','pago','pago_retrasado') ORDER BY n.fecha_creacion DESC");
  const cards = rows.map(n=>`<a class="notification-card ${n.leida?'read':'unread'}" href="${esc(n.link||'#')}"><span class="notification-icon ${n.tipo}">${n.tipo==='entrega'?'E':'$'}</span><div><b>${esc(n.mensaje)}</b><small>${new Date(n.fecha_creacion).toLocaleString('es-MX')}</small></div><em>${n.leida?'Leída':'Nueva'}</em></a>`).join('') || '<p class="empty-state">No hay recordatorios pendientes.</p>';
  const content = `<div class="page-heading split"><div><p class="eyebrow">RECORDATORIOS</p><h1>Notificaciones</h1><p>Entregas próximas y pagos pendientes.</p></div><form method="POST"><input type="hidden" name="action" value="read_all"><button class="btn btn-secondary">Marcar todas como leídas</button></form></div><div class="notification-list">${cards}</div>`;
  html(res,layout('Notificaciones',content,true,await unread()));
}

const monthKey=value=>String(value||'').match(/^\d{4}-(0[1-9]|1[0-2])$/)?.[0]||new Date().toISOString().slice(0,7);
const yearKey=value=>String(value||'').match(/^\d{4}$/)?.[0]||String(new Date().getFullYear());
function monthsInclusive(start,end) {
  const a=new Date(`${start}T12:00:00`),b=new Date(`${end}T12:00:00`);
  return Math.max(0,(b.getFullYear()-a.getFullYear())*12+b.getMonth()-a.getMonth()+1);
}
function expenseAmountForPeriod(expense,start,end) {
  const expenseStart=sqlDate(expense.fecha_inicio),expenseEnd=expense.fecha_fin?sqlDate(expense.fecha_fin):'9999-12-31';
  if(expenseStart>end||expenseEnd<start)return 0;
  if(expense.frecuencia==='unica')return expenseStart>=start&&expenseStart<=end?Number(expense.monto):0;
  if(expense.frecuencia==='anual'){
    const first=new Date(`${expenseStart}T12:00:00`),periodStart=new Date(`${start}T12:00:00`),periodEnd=new Date(`${end}T12:00:00`);
    let occurrences=0;
    for(let year=periodStart.getFullYear();year<=periodEnd.getFullYear();year++){
      const key=new Date(year,first.getMonth(),first.getDate(),12).toISOString().slice(0,10);
      if(key>=expenseStart&&key<=expenseEnd&&key>=start&&key<=end)occurrences++;
    }
    return Number(expense.monto)*occurrences;
  }
  const overlapStart=expenseStart>start?expenseStart:start,overlapEnd=expenseEnd<end?expenseEnd:end;
  return Number(expense.monto)*monthsInclusive(overlapStart,overlapEnd);
}
async function financialData(year,month=null) {
  const start=month?`${month}-01`:`${year}-01-01`;
  const endDate=month?new Date(`${month}-01T12:00:00`):new Date(`${year}-12-01T12:00:00`);
  if(month)endDate.setMonth(endDate.getMonth()+1,0); else endDate.setMonth(12,0);
  const end=endDate.toISOString().slice(0,10);
  const incomes=await query(`SELECT DATE_FORMAT(fecha_pago,'%Y-%m') periodo,SUM(monto) total FROM pagos WHERE DATE(fecha_pago) BETWEEN ? AND ? GROUP BY DATE_FORMAT(fecha_pago,'%Y-%m') ORDER BY periodo`,[start,end]);
  const expenses=await query('SELECT * FROM gastos WHERE fecha_inicio<=? AND (fecha_fin IS NULL OR fecha_fin>=?) ORDER BY fecha_inicio,concepto',[end,start]);
  const paymentDetails=await query(`SELECT pa.id,pa.fecha_pago,pa.monto,pa.metodo,p.id pedido_id,p.nombre_evento,p.fecha_evento,
    COALESCE(p.cliente_nombre_snapshot,c.nombre,'Cliente sin nombre') cliente_nombre
    FROM pagos pa JOIN pedidos p ON p.id=pa.pedido_id LEFT JOIN clientes c ON c.id=p.cliente_id
    WHERE DATE(pa.fecha_pago) BETWEEN ? AND ? ORDER BY pa.fecha_pago,pa.id`,[start,end]);
  const incomeMap=new Map(incomes.map(row=>[row.periodo,Number(row.total)]));
  const months=month?[month]:Array.from({length:12},(_,index)=>`${year}-${String(index+1).padStart(2,'0')}`);
  const rows=months.map(key=>{
    const monthStart=`${key}-01`,date=new Date(`${key}-01T12:00:00`);date.setMonth(date.getMonth()+1,0);
    const monthEnd=date.toISOString().slice(0,10),income=incomeMap.get(key)||0;
    const expense=expenses.reduce((sum,item)=>sum+expenseAmountForPeriod(item,monthStart,monthEnd),0);
    return {key,label:capitalizeMonth(new Date(`${key}-15T12:00:00`).toLocaleDateString('es-MX',{month:'long',year:'numeric'})),income,expense,net:income-expense};
  });
  const expenseDetails=expenses.map(expense=>({...expense,importe_periodo:expenseAmountForPeriod(expense,start,end)})).filter(expense=>expense.importe_periodo>0);
  return {year,month,start,end,rows,expenses,paymentDetails,expenseDetails,totalIncome:rows.reduce((s,r)=>s+r.income,0),totalExpense:rows.reduce((s,r)=>s+r.expense,0),get net(){return this.totalIncome-this.totalExpense}};
}

const balanceLabel=net=>net>0?'Ganancia':net<0?'Pérdida':'Balance en cero';

async function financesPage(req,res,url,current) {
  let error='',success='';
  if(req.method==='POST'){
    const form=await formBody(req),action=form.get('action');
    if(action==='save_scoped_expenses'){
      const month=form.get('mes'), scope=form.get('scope');
      if(!/^\d{4}-(0[1-9]|1[0-2])$/.test(month||'')||!['orders','external'].includes(scope))return send(res,400,'Periodo inválido.');
      const [year,number]=month.split('-').map(Number);
      const first=month+'-01',last=sqlDate(new Date(Date.UTC(year,number,0)));
      const conn=await db().getConnection();
      try {
        await conn.beginTransaction();
        for(const key of new Set(form.getAll('expense_id'))){
          const id=Number(key);
          const [[item]]=await conn.execute('SELECT * FROM gastos WHERE id=? FOR UPDATE',[id]);
          if(!item||Boolean(item.pedido_id)!==(scope==='orders')||expenseAmountForPeriod(item,first,last)<=0)throw new Error('Gasto fuera del periodo');
          if(form.get('delete_'+id)==='1'){await conn.execute('DELETE FROM gastos WHERE id=?',[id]);continue;}
          const concept=String(form.get('concept_'+id)||'').trim(), amount=Number(form.get('amount_'+id));
          const end=form.get('end_'+id)||null;
          if(!concept||concept.length>180||!Number.isFinite(amount)||amount<=0||end&&end<sqlDate(item.fecha_inicio))throw new Error('Datos de gasto inválidos');
          await conn.execute('UPDATE gastos SET concepto=?,monto=?,fecha_fin=? WHERE id=?',[concept,amount,end,id]);
        }
        await conn.commit();
      } catch(error){await conn.rollback();throw error;} finally{conn.release();}
      return redirect(res,`/admin/finanzas.php?mes=${month}`);
    }
    if(action==='create_expense'||action==='edit_expense'){
      const concept=String(form.get('concepto')||'').trim(),amount=Number(form.get('monto')),frequency=['mensual','anual'].includes(form.get('frecuencia'))?form.get('frecuencia'):'unica';
      const start=String(form.get('fecha_inicio')||''),end=frequency!=='unica'&&form.get('fecha_fin')?String(form.get('fecha_fin')):null;
      const orderId=form.get('origen')==='pedido'?Number(form.get('pedido_id')):null;
      if(form.get('origen')==='pedido' && (!orderId || !await one('SELECT id FROM pedidos WHERE id=?',[orderId])))error='Selecciona un pedido válido.';
      else if(!concept||!start||!(amount>0))error='Completa el concepto, monto y fecha del gasto.';
      else if(end&&end<start)error='La fecha final no puede ser anterior a la fecha inicial.';
      else {
        if(action==='edit_expense') await query('UPDATE gastos SET concepto=?,monto=?,frecuencia=?,fecha_inicio=?,fecha_fin=?,pedido_id=?,activo=1 WHERE id=?',[concept,amount,frequency,start,end,orderId,Number(form.get('id'))]);
        else await query('INSERT INTO gastos(concepto,monto,frecuencia,fecha_inicio,fecha_fin,activo,creado_por,pedido_id) VALUES(?,?,?,?,?,1,?,?)',[concept,amount,frequency,start,end,current.user,orderId]);
        return redirect(res,'/admin/finanzas.php');
      }
    } else if(action==='delete_expense'){
      await query('DELETE FROM gastos WHERE id=?',[Number(form.get('id'))]); return redirect(res,'/admin/finanzas.php');
    }
  }
  const month=monthKey(url.searchParams.get('mes')),year=yearKey(url.searchParams.get('anio')||month.slice(0,4));
  const monthly=await financialData(month.slice(0,4),month),annual=await financialData(year);
  const allExpenses=await query('SELECT * FROM gastos ORDER BY activo DESC,fecha_inicio DESC,id DESC');
  const monthOptions=Array.from({length:24},(_,index)=>{const date=new Date();date.setMonth(date.getMonth()-index);const key=date.toISOString().slice(0,7),label=date.toLocaleDateString('es-MX',{month:'long',year:'numeric'});return `<option value="${key}" ${key===month?'selected':''}>${esc(label)}</option>`}).join('');
  const yearOptions=Array.from({length:8},(_,index)=>String(new Date().getFullYear()-index)).map(value=>`<option value="${value}" ${value===year?'selected':''}>${value}</option>`).join('');
  const annualRows=annual.rows.map(row=>`<tr><td class="capitalize">${esc(row.label)}</td><td>${money(row.income)}</td><td>${money(row.expense)}</td><td class="financial-result ${row.net>=0?'positive':'negative'}">${money(row.net)}</td></tr>`).join('');
  const orderNames=await query(`SELECT p.id,COALESCE(p.cliente_nombre_snapshot,CONCAT_WS(' ',c.nombre,c.apellidos)) cliente_nombre,p.nombre_evento,p.fecha_creacion,p.fecha_evento,
    COALESCE((SELECT SUM(monto) FROM pagos WHERE pedido_id=p.id),0) recibido
    FROM pedidos p LEFT JOIN clientes c ON c.id=p.cliente_id ORDER BY cliente_nombre,p.id DESC`);
  const orderLabel=order=>`${order.cliente_nombre} · ${order.nombre_evento||'Evento'} · ${sqlDate(order.fecha_creacion)} · #${order.id}`;
  const orderChoices=`<datalist id="expense-orders">${orderNames.map(order=>`<option value="${esc(orderLabel(order))}" data-id="${order.id}" data-client="${esc(order.cliente_nombre)}" data-event="${esc(order.nombre_evento)}" data-date="${sqlDate(order.fecha_creacion)}"></option>`).join('')}</datalist>`;
  const originFields=(id=null)=>`<label>Origen<select name="origen"><option value="externo">Externo</option><option value="pedido" ${id?'selected':''}>Pedido</option></select></label><div class="expense-order-picker wide" data-order-picker ${id?'':'hidden'}><label>Buscar pedido por cliente, fecha o número de pedido<input list="expense-orders" placeholder="Escribe el nombre del cliente" value="${esc(orderNames.find(order=>order.id===id)?orderLabel(orderNames.find(order=>order.id===id)):'')}"><input type="hidden" name="pedido_id" value="${id||''}"></label><div class="expense-order-details" hidden><label>Nombre del cliente<input data-order-detail="client" readonly></label><label>Tipo de evento<input data-order-detail="event" readonly></label><label>Fecha del pedido<input data-order-detail="date" readonly></label><label>Número de pedido<input data-order-detail="id" readonly></label></div></div>`;
  const frequencyLabel=item=>({unica:'Única ocasión',mensual:'Mensual',anual:'Anual'}[item.frecuencia]||item.frecuencia);
  const monthlyOrders=orderNames.filter(order=>monthly.paymentDetails.some(payment=>payment.pedido_id===order.id)||monthly.expenseDetails.some(expense=>expense.pedido_id===order.id));
  const table=(head,rows)=>`<div class="table-scroll"><table class="data-table"><thead><tr>${head.map(title=>`<th>${title}</th>`).join('')}</tr></thead><tbody>${rows||`<tr><td colspan="${head.length}">Sin movimientos</td></tr>`}</tbody></table></div>`;
  const chosenMonth=/^\d{4}-(0[1-9]|1[0-2])$/.test(url.searchParams.get('mes')||'');
  const manager=(scope,title)=>{
    if(!chosenMonth)return '';
    const items=monthly.expenseDetails.filter(item=>Boolean(item.pedido_id)===(scope==='orders')).sort((a,b)=>sqlDate(a.fecha_inicio).localeCompare(sqlDate(b.fecha_inicio))||(a.pedido_id||0)-(b.pedido_id||0)||a.id-b.id);
    const itemContext=item=>[displayDate(item.fecha_inicio),frequencyLabel(item),item.pedido_id?'Pedido #'+item.pedido_id:'Externo',orderNames.find(order=>order.id===item.pedido_id)?.cliente_nombre].filter(Boolean).join(' · ');
    return `<button type="button" class="btn receipt-primary" onclick="document.getElementById('expenses-${scope}').showModal()">Administrar gastos</button><dialog id="expenses-${scope}" class="finance-expense-dialog" aria-label="${title}" data-expense-manager><form method="POST" novalidate><div class="expense-filter-bar"><h2>${title}</h2><p class="expense-period">${esc(monthly.rows[0]?.label)}</p><div class="expense-filters"><label>Buscar gasto<input type="search" data-search placeholder="Buscar por concepto, cliente o pedido…"></label><label>Fecha del gasto<input type="date" data-date min="${monthly.start}" max="${monthly.end}"></label><button class="btn btn-secondary" type="button" data-clear>Limpiar búsqueda y filtros</button></div><p aria-live="polite" data-results></p></div><input type="hidden" name="action" value="save_scoped_expenses"><input type="hidden" name="scope" value="${scope}"><input type="hidden" name="mes" value="${month}">${items.length?`<div class="expense-manager-grid"><div class="expense-options" role="group" aria-label="Gastos">${items.map(item=>`<button type="button" class="expense-option" aria-pressed="false" aria-controls="expense-editor-${item.id}" data-select-expense="${item.id}" data-day="${sqlDate(item.fecha_inicio)}" data-context="${esc(itemContext(item))}" data-total="${Number(item.importe_periodo)}"><span><strong data-option-concept>${esc(item.concepto)}</strong><small>${esc(itemContext(item))}</small><small data-draft-label></small></span><span data-option-amount>${money(item.monto)}</span></button>`).join('')}<div data-empty hidden><p>No se encontraron gastos con esos criterios.</p><button class="btn btn-secondary" type="button" data-clear>Limpiar búsqueda y filtros</button></div></div><div><p data-editor-prompt>Selecciona un gasto para editarlo.</p>${items.map(item=>`<section aria-label="Editar gasto" id="expense-editor-${item.id}" data-editor="${item.id}" hidden><h3>Editar gasto</h3><p>${esc(itemContext(item))}</p><input type="hidden" name="expense_id" value="${item.id}"><label>Concepto<input name="concept_${item.id}" value="${esc(item.concepto)}" required maxlength="180"></label><label>Monto (MXN)<input type="number" step=".01" min=".01" name="amount_${item.id}" value="${Number(item.monto)}" required></label>${item.frecuencia==='unica'?'':`<label>Fecha final<input type="date" name="end_${item.id}" value="${sqlDate(item.fecha_fin)}"></label>`}<label class="inline-checkbox expense-delete-option"><input type="checkbox" name="delete_${item.id}" value="1">Eliminar al guardar</label></section>`).join('')}</div></div>`:'<p>Sin gastos en este mes.</p>'}<div class="payment-actions"><button class="btn receipt-primary" ${items.length?'':'disabled'}>Guardar cambios</button><button class="btn btn-secondary" type="button" onclick="this.closest('dialog').close()">Cancelar</button></div></form></dialog>`;
  };
  const breakdown=`<section class="card"><div class="finance-scope-head"><h2>Ingresos &amp; Gastos | Pedidos</h2>${manager('orders','Administrar gastos de pedidos')}</div>${monthlyOrders.map(order=>{
    const income=monthly.paymentDetails.filter(item=>item.pedido_id===order.id);
    const expenses=monthly.expenseDetails.filter(item=>item.pedido_id===order.id);
    const received=income.reduce((sum,item)=>sum+Number(item.monto),0),spent=expenses.reduce((sum,item)=>sum+item.importe_periodo,0);
    const net=received-spent;
    return `<details class="finance-order" name="finance-month-orders"><summary><span><strong>Pedido #${order.id} · ${esc(order.cliente_nombre)}</strong><small>${esc(order.nombre_evento)} · ${displayDate(order.fecha_evento)}</small></span><span class="finance-order-metrics"><span><small>Ingreso</small><strong>${money(received)}</strong></span><span><small>Gastos</small><strong>${money(spent)}</strong></span><strong class="financial-result ${net>0?'positive':net<0?'negative':''}"><small>${balanceLabel(net)}</small>${money(net)}</strong></span><span class="finance-chevron" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg></span></summary><div class="finance-order-body"><h3>Información del pedido</h3>
    ${table(['Nombre del cliente','Tipo de evento','Fecha del evento','N.º de pedido'],`<tr><td>${esc(order.cliente_nombre)}</td><td>${esc(order.nombre_evento)}</td><td>${displayDate(order.fecha_evento)}</td><td>#${order.id}</td></tr>`)}
    <h3>Desglose de ingresos</h3>${table(['Ingreso recibido (MXN)','Fecha de pago registrado','Método'],income.map(item=>`<tr><td>${money(item.monto)}</td><td>${displayDate(item.fecha_pago)}</td><td>${esc(item.metodo)}</td></tr>`).join(''))}
    <h3>Desglose de gastos</h3>${table(['Gasto del pedido (MXN)','Fecha de gasto registrado'],expenses.map(item=>`<tr><td>${esc(item.concepto)} · ${money(item.importe_periodo)}</td><td>${displayDate(item.fecha_inicio)}</td></tr>`).join(''))}
    <p><strong class="financial-result ${net>0?'positive':net<0?'negative':''}">${balanceLabel(net)} (MXN):</strong> ${money(net)}</p></div></details>`;
  }).join('')||'<p>Sin movimientos por pedido en el mes seleccionado.</p>'}</section><section class="card"><div class="finance-scope-head"><h2>Gastos externos</h2>${manager('external','Administrar gastos externos')}</div>${table(['Concepto','Tipo','Fecha','Monto (MXN)'],monthly.expenseDetails.filter(item=>!item.pedido_id).map(item=>`<tr><td>${esc(item.concepto)}</td><td>${frequencyLabel(item)}</td><td>${displayDate(item.fecha_inicio)}</td><td>${money(item.importe_periodo)}</td></tr>`).join(''))}</section>`;
  const originScript=`<script>document.querySelectorAll('[data-expense-origin]').forEach(form=>{const picker=form.querySelector('[data-order-picker]'),search=picker.querySelector('input[list]');const sync=()=>{const active=form.elements.origen.value==='pedido';picker.hidden=!active;const option=[...document.querySelectorAll('#expense-orders option')].find(option=>option.value===search.value);form.elements.pedido_id.value=active?option?.dataset.id||'':'';picker.querySelector('.expense-order-details').hidden=!active||!option;picker.querySelectorAll('[data-order-detail]').forEach(input=>input.value=option?.dataset[input.dataset.orderDetail]||'');search.setCustomValidity(active&&!option?'Selecciona un pedido registrado.':'')};form.elements.origen.addEventListener('change',sync);search.addEventListener('input',sync);sync()});</script>`;
  const summary=(data,label)=>`<section class="finance-summary"><article><small>INGRESOS ${label}</small><strong>${money(data.totalIncome)}</strong></article><article><small>GASTOS ${label}</small><strong>${money(data.totalExpense)}</strong></article><article class="${data.net>=0?'positive':'negative'}"><small>${balanceLabel(data.net)} ${label}</small><strong>${money(data.net)}</strong></article></section>`;
  const content=`<div class="page-heading split"><div><p class="eyebrow">CONTROL FINANCIERO</p><h1>Finanzas</h1><p>Consulta ingresos recibidos, gastos y el resultado del negocio.</p></div><button type="button" class="btn btn-primary" data-reveal="nuevo-gasto">Registrar gasto</button></div>${error?`<p class="error-banner">${esc(error)}</p>`:''}${success?`<p class="success-banner">${esc(success)}</p>`:''}<section id="nuevo-gasto" class="card reveal-panel" hidden><div class="reveal-panel-heading"><h2>Registro de gasto</h2><button type="button" class="btn btn-secondary" data-close-expense>Cerrar</button></div><form method="POST" class="form-grid" data-expense-origin><input type="hidden" name="action" value="create_expense">${originFields()}<label>Concepto<input name="concepto" required></label><label>Monto<input type="number" min="0.01" step="0.01" name="monto" required></label><label>Tipo<select name="frecuencia" data-expense-frequency><option value="unica">Una sola ocasión</option><option value="mensual">Mensualidad</option><option value="anual">Anualmente</option></select></label><label>Fecha inicial<input type="date" name="fecha_inicio" required></label><label data-expense-end hidden>Fecha final (opcional)<input type="date" name="fecha_fin"></label><button class="btn btn-primary">Guardar gasto</button></form></section><section class="card"><div class="finance-filter-heading"><div><p class="eyebrow">RESUMEN MENSUAL</p><h2>Resultado del mes</h2></div><form method="GET" class="finance-filter"><label>Mes<select name="mes">${monthOptions}</select></label><input type="hidden" name="anio" value="${year}"><button class="btn btn-secondary">Consultar</button><a class="btn btn-primary" href="/admin/finanzas_pdf.php?periodo=mensual&mes=${month}">Descargar PDF mensual</a></form></div>${summary(monthly,'DEL MES')}</section>${breakdown}<section class="card"><div class="finance-filter-heading"><div><p class="eyebrow">RESUMEN ANUAL</p><h2>Ingresos, gastos y resultado por mes</h2></div><form method="GET" class="finance-filter"><input type="hidden" name="mes" value="${month}"><label>Año<select name="anio">${yearOptions}</select></label><button class="btn btn-secondary">Consultar</button><a class="btn btn-primary" href="/admin/finanzas_pdf.php?periodo=anual&anio=${year}">Descargar PDF anual</a></form></div>${summary(annual,'DEL AÑO')}<div class="table-scroll"><table class="data-table finance-table"><thead><tr><th>Mes</th><th>Ingresos</th><th>Gastos</th><th>Ganancia / pérdida</th></tr></thead><tbody>${annualRows}</tbody></table></div></section><script>(()=>{const panel=document.getElementById('nuevo-gasto'),open=document.querySelector('[data-reveal="nuevo-gasto"]'),close=document.querySelector('[data-close-expense]'),frequency=document.querySelector('[data-expense-frequency]'),end=document.querySelector('[data-expense-end]');const sync=()=>end.hidden=!['mensual','anual'].includes(frequency.value);open?.addEventListener('click',()=>{panel.hidden=false;open.setAttribute('aria-expanded','true');panel.querySelector('input:not([type=hidden])')?.focus()});close?.addEventListener('click',()=>{panel.hidden=true;open.setAttribute('aria-expanded','false');open.focus()});frequency?.addEventListener('change',sync);sync()})();</script>`;
  html(res,layout('Finanzas',content+orderChoices+originScript+'<script src="/finance-expenses.js" defer></script>',true,await unread()));
}

async function pdfDesignImage(buffer) {
  if (!buffer?.length) return null;
  try {
    const {default: sharp}=await import('sharp');
    return await sharp(buffer,{limitInputPixels:40_000_000}).rotate()
      .resize(1400,1400,{fit:'inside',withoutEnlargement:true}).png().toBuffer();
  } catch (error) {
    if (Buffer.isBuffer(buffer) && (buffer.subarray(0,3).equals(Buffer.from([0xff,0xd8,0xff])) || buffer.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])))) return buffer;
    throw new Error('No se pudo preparar la foto del diseño para el PDF.',{cause:error});
  }
}

function brandedPdfDocument(doc,title,sections,subtitle='') {
  const ink='#3F222B',accent='#7A1E3C',border='#EBCBD4',cream='#FFF8F3',blush='#FCE8EE';
  const left=42,width=doc.page.width-84,bottom=doc.page.height-55;
  let page=0,y=0;
  const regular=`${process.cwd()}/fonts/DMSans-Regular.ttf`,bold=`${process.cwd()}/fonts/DMSans-Bold.ttf`;
  const logo=`${process.cwd()}/img/sello-etiqueta-frambuesa.png`;
  doc.registerFont('Brand',existsSync(regular)?regular:'Helvetica');
  doc.registerFont('Brand Bold',existsSync(bold)?bold:'Helvetica-Bold');
  const clean=value=>String(value??'').normalize('NFC').replace(/Ð/g,'');
  function header(heading,sub){
    page++;
    doc.rect(0,0,doc.page.width,doc.page.height).fill(cream);
    if(existsSync(logo))doc.image(logo,left,36,{fit:[47,47]});
    doc.font('Times-Roman').fontSize(page===1||heading!==title?26:19).fillColor(accent).text(heading,left+60,39,{width:width-60});
    if(sub)doc.font('Brand').fontSize(11).fillColor(ink).text(sub,left+60,70,{width:width-60});
    doc.moveTo(left,92).lineTo(left+width,92).strokeColor(border).stroke();
    // Keep the footer within PDFKit's writable area to avoid an implicit page break.
    doc.font('Brand').fontSize(8).fillColor(ink).text([process.env.BUSINESS_PHONE,process.env.BUSINESS_EMAIL||'mtydulcecapricho@gmail.com',`Página ${page}`].filter(Boolean).join(' · '),left,doc.page.height-53,{width,align:'center',height:10});
    y=108;
  }
  function next(heading=title,sub='Continuación'){doc.addPage();header(heading,sub);}
  function heading(label){doc.font('Brand Bold').fontSize(11).fillColor(accent).text(label,left,y,{width});y+=21;}
  function row(values,columns=false,shade=false){
    const cell=width/values.length;
    doc.font(columns?'Brand Bold':'Brand').fontSize(columns?8:9.5);
    const height=Math.max(23,...values.map(value=>doc.heightOfString(clean(value),{width:cell-12})+12));
    doc.rect(left,y,width,height).fill(columns?accent:shade?blush:'#FFFFFF');
    values.forEach((value,index)=>doc.fillColor(columns?'#FFFFFF':ink).text(clean(value),left+index*cell+6,y+6,{width:cell-12,align:index===values.length-1?'right':'left'}));
    y+=height;
  }
  header(title,subtitle);
  for(const section of sections){
    if(section.newPage)next(section.title,'Resumen financiero anual · Desglose mensual');
    if(section.bookmark)doc.outline.addItem(section.bookmark);
    if(section.kpis){
      if(y+66>bottom)next();
      const gap=12,cell=(width-2*gap)/3;
      section.kpis.forEach(([label,value],i)=>{
        const x=left+i*(cell+gap), good=section.net>=0;
        const fill=i===2?(good?'#EAF7EF':'#FCE8EE'):'#FFFFFF';
        const tone=i===2&&good?'#205C43':accent;
        doc.roundedRect(x,y,cell,58,7).fillAndStroke(fill,i===2&&good?'#B9DDCB':border);
        doc.font('Brand Bold').fontSize(8).fillColor(tone).text(label,x+12,y+10,{width:cell-24});
        doc.fontSize(15).text(value,x+12,y+30,{width:cell-24,align:'right'});
      });
      y+=72;
      if(!section.columns&&!section.fields&&!section.lines)continue;
    }
    if(section.highlight){
      const [amount,inWords,status]=section.highlight;
      doc.roundedRect(left,y,width,98,7).fillAndStroke(blush,border);
      doc.font('Brand Bold').fontSize(10).fillColor(accent).text(section.title.toUpperCase(),left+14,y+12,{width:width-28});
      doc.fontSize(23).text(amount,left+14,y+28,{width:width-28});
      doc.font('Brand').fontSize(10).fillColor(ink).text(inWords,left+14,y+60,{width:width-28});
      doc.font('Brand Bold').fillColor(accent).text(status,left+14,y+76,{width:width-28});
      y+=112;
      continue;
    }
    if(section.image){
      const height=225;
      if(y+height+21>bottom)next();
      heading(section.title);
      doc.roundedRect(left,y,width,height,7).fillAndStroke('#FFFFFF',border);
      doc.image(section.image,left+10,y+10,{fit:[width-20,height-20],align:'center',valign:'center'});
      y+=height+14;
      continue;
    }
    if(y+74>bottom)next();
    if(!section.newPage)heading(section.title);
    if(section.columns){
      row(section.columns,true);
      section.rows.forEach((values,index)=>{
        doc.font('Brand').fontSize(9.5);
        const cell=width/values.length-12;
        const height=Math.max(23,...values.map(value=>doc.heightOfString(clean(value),{width:cell})+12));
        if(y+height>bottom){next();heading(section.title);row(section.columns,true);}
        row(values,false,index%2===1);
      });
    }
    if(section.fields){
      for(let index=0;index<section.fields.length;index+=2){
        const fields=section.fields.slice(index,index+2),cell=(width-10)/2;
        doc.font('Brand').fontSize(10);
        const height=Math.max(42,...fields.map(([,value])=>doc.heightOfString(clean(value),{width:cell-16})+26));
        if(y+height>bottom){next();heading(section.title);}
        fields.forEach(([label,value],j)=>{
          const x=left+j*(cell+10);
          doc.roundedRect(x,y,cell,height,5).fillAndStroke('#FFFFFF',border);
          doc.font('Brand Bold').fontSize(8).fillColor(accent).text(label.toUpperCase(),x+8,y+7,{width:cell-16});
          doc.font('Brand').fontSize(10).fillColor(ink).text(clean(value),x+8,y+20,{width:cell-16});
        });
        y+=height+7;
      }
    }
    for(const line of section.lines||[]){
      for(const paragraph of clean(line).split(/\r?\n/)){
        doc.font('Brand').fontSize(10).fillColor(ink);
        const height=doc.heightOfString(paragraph,{width});
        if(y+Math.min(height,28)>bottom){next();heading(section.title);doc.font('Brand').fontSize(10).fillColor(ink);}
        doc.text(paragraph,left,y,{width});
        y=doc.y+6;
      }
    }
    y+=14;
  }
}

async function deliverPdf(res,title,filename,render,inline=false){
  const doc=new PDFDocument({size:'LETTER',margin:42,info:{Title:title,Author:'Dulce Capricho'}});
  const chunks=[];
  const completed=new Promise((resolve,reject)=>{
    doc.on('data',chunk=>chunks.push(chunk));
    doc.once('end',()=>resolve(Buffer.concat(chunks)));
    doc.once('error',reject);
  });
  try { await render(doc); } catch(error) { doc.destroy(); throw error; }
  doc.end();
  const pdf=await completed;
  const ascii=filename.normalize('NFKD').replace(/[^\x20-\x7E]/g,'').replace(/["\\]/g,'');
  return send(res,200,pdf,{
    'Content-Type':'application/pdf',
    'Content-Disposition':`${inline?'inline':'attachment'}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`,
    'Content-Length':pdf.length,
    'Cache-Control':'private, no-store'
  });
}

function writeBrandedPdf(res,title,filename,sections,inline=false,subtitle=''){
  return deliverPdf(res,title,filename,doc=>brandedPdfDocument(doc,title,sections,subtitle),inline);
}

function renderFinancialPdfDocument(doc,data,periodLabel) {
  const totals=row=>[money(row.income),money(row.expense),money(row.net)];
  const kpi=(row,period='MES')=>({title:'Resumen',net:row.net,kpis:['INGRESOS','GASTOS',balanceLabel(row.net).toUpperCase()].map((label,i)=>[`${label} DEL ${period}`,totals(row)[i]])});
  const year={income:data.totalIncome,expense:data.totalExpense,net:data.net};
  const sections=[{...kpi(year,data.month?'MES':'AÑO'),bookmark:data.month?undefined:'Resumen anual'}];
  if(!data.month)sections.push({title:'Resumen por mes',columns:['Mes','Ingresos','Gastos','Monto final'],rows:[...data.rows.map(row=>[row.label,...totals(row)]),['Total del año',...totals(year)]]});
  const empty=[];
  for(const row of data.rows){
    const [year,month]=row.key.split('-').map(Number);
    const first=row.key+'-01',last=sqlDate(new Date(Date.UTC(year,month,0)));
    const payments=data.paymentDetails.filter(item=>sqlDate(item.fecha_pago).slice(0,7)===row.key);
    const expenses=data.expenses.map(item=>[item,expenseAmountForPeriod(item,first,last)]).filter(([,amount])=>amount>0);
    if(!data.month&&!payments.length&&!expenses.length){empty.push(row.label);continue;}
    if(!data.month)sections.push({...kpi(row),title:row.label,newPage:true,bookmark:row.label});
    sections.push(payments.length?{title:'Pagos recibidos',columns:['Fecha','Pedido','Cliente','Evento','Método','Monto (MXN)'],rows:[...payments.map(item=>[displayDate(item.fecha_pago),'#'+item.pedido_id,item.cliente_nombre,item.nombre_evento,item.metodo,money(item.monto)]),['Subtotal','','','','',money(row.income)]]}:{title:'Pagos recibidos',lines:['Sin pagos registrados.']});
    sections.push(expenses.length?{title:'Desglose de gastos',columns:['Fecha','Categoría','Concepto','Pedido','Tipo','Monto (MXN)'],rows:[...expenses.map(([item,amount])=>[displayDate(item.fecha_inicio),item.pedido_id?'Pedido':'Externo',item.concepto,item.pedido_id?'#'+item.pedido_id:'',item.frecuencia,money(amount)]),['Subtotal','','','','',money(row.expense)]]}:{title:'Desglose de gastos',lines:['Sin gastos registrados.']});
    sections.push({title:'Conciliación',columns:['Ingresos','Gastos','Monto final'],rows:[totals(row)]});
  }
  if(empty.length)sections.push({title:'Meses sin movimientos',lines:[empty.join(', ')]});
  brandedPdfDocument(doc,data.month?'Resumen financiero':'Resumen financiero anual',sections,periodLabel);
}
async function writeFinancialPdf(res,url) {
  const annual=url.searchParams.get('periodo')==='anual';
  const year=yearKey(url.searchParams.get('anio')),month=monthKey(url.searchParams.get('mes'));
  const data=annual?await financialData(year):await financialData(month.slice(0,4),month);
  const label=annual?`Año ${year}`:capitalizeMonth(new Date(`${month}-15T12:00:00`).toLocaleDateString('es-MX',{month:'long',year:'numeric'}));
  return deliverPdf(res,`Resumen financiero ${label}`,`Resumen financiero - ${label}.pdf`,doc=>renderFinancialPdfDocument(doc,data,label));
}

function orderPdfFields(order) {
  return [['Cliente',order.cliente_nombre],['Celular',order.telefono],['Evento',order.nombre_evento],
    ['Fecha del evento',order.fecha_evento&&displayDate(order.fecha_evento)],['Correo',order.email],
    ['Pastel o postre',order.invitacion_nombre]].filter(([,value])=>value&& !/^(no aplica|sin registro)$/i.test(value));
}

function orderPdfTotals(order) {
  const total=Number(order.precio_final)||0,paid=Number(order.pagado)||0;
  return [money(total),money(paid),money(order.cancelado?0:Math.max(0,total-paid))];
}

async function renderOrderPdfDocument(doc,order) {
  const sections=[{title:'Datos del pedido',fields:orderPdfFields(order)}];
  if(order.caracteristicas)sections.push({title:'Descripción del pedido',lines:[order.caracteristicas]});
  if(order.services?.length)sections.push({title:'Servicios adicionales',columns:['Servicio','Importe (MXN)'],rows:order.services.map(item=>[item.nombre,money(item.precio)])});
  if(order.notas?.trim()&&order.notas.trim()!==order.caracteristicas?.trim())sections.push({title:'Notas',lines:[order.notas]});
  sections.push({title:'Resumen económico',net:0,kpis:['VALOR DEL SERVICIO','TOTAL PAGADO','SALDO PENDIENTE'].map((label,i)=>[label,orderPdfTotals(order)[i]])});
  const design=await pdfDesignImage(order.diseno_imagen);
  if(design)sections.push({title:'Foto del diseño',image:design});
  brandedPdfDocument(doc,'Contratación de servicio',sections,`Pedido #${order.id}`);
}

function renderPaymentsPdfDocument(doc,order) {
  const totals=orderPdfTotals(order);
  const history=(order.payments||[]).map(payment=>[displayDate(payment.fecha_pago),payment.metodo,money(payment.monto)]);
  const status=order.cancelado?'Cancelado':Number(order.pagado)>=Number(order.precio_final)?'Pagado':'Saldo pendiente';
  brandedPdfDocument(doc,'Desglose de pagos',[
    {title:'Datos del pedido',fields:orderPdfFields(order)},
    history.length?{title:'Historial de pagos',columns:['Fecha','Método','Monto (MXN)'],rows:[...history,['Total pagado','',totals[1]]]}:{title:'Historial de pagos',lines:['Sin pagos registrados.']},
    {title:'Resumen económico',net:0,kpis:['TOTAL DEL PEDIDO','TOTAL PAGADO','SALDO PENDIENTE'].map((label,i)=>[label,totals[i]])}
  ],`Pedido #${order.id} · ${status}`);
}

function cleanDownloadComponent(value) {
  return String(value || 'Cliente').replace(/[<>:"/\\|?*\u0000-\u001F]/g,' ').replace(/\s+/g,' ').trim().slice(0,100) || 'Cliente';
}

function writePdf(res, order, paymentsOnly = false) {
  const clientName = cleanDownloadComponent(order.cliente_nombre);
  const filename = paymentsOnly ? `${clientName} - Desglose de pagos.pdf` : `${clientName} - Pedido #${order.id}.pdf`;
  const title=`${paymentsOnly?'Desglose de pagos':'Contratación de servicio'} · Pedido #${order.id}`;
  return deliverPdf(res,title,filename,doc=>(paymentsOnly?renderPaymentsPdfDocument:renderOrderPdfDocument)(doc,order));
}

async function orderDesignImageResponse(res,url) {
  const id=Number(url.searchParams.get('id'));
  const image=id?await one('SELECT diseno_imagen,diseno_imagen_mime,diseno_imagen_nombre FROM pedidos WHERE id=?',[id]):null;
  if(!image?.diseno_imagen)return send(res,404,'Imagen no encontrada',{'Content-Type':'text/plain; charset=utf-8'});
  const filename=cleanDownloadComponent(image.diseno_imagen_nombre||`diseno-pedido-${id}`);
  return send(res,200,image.diseno_imagen,{
    'Content-Type':String(image.diseno_imagen_mime||'application/octet-stream'),
    'Content-Disposition':`inline; filename="${filename}"`,
    'Cache-Control':'private, max-age=300',
    'X-Content-Type-Options':'nosniff',
    'Content-Security-Policy':"default-src 'none'; sandbox"
  });
}

async function adminHandler(req, res, url) {
  if (url.pathname.endsWith('/logout.php')) return redirect(res,'/admin/login.php',{'Set-Cookie':clearCookie()});
  const current=requireAdmin(req,res); if(!current)return;
  const activeUser=await one('SELECT activo,rol FROM administradores WHERE username=?',[current.user]);
  if(!activeUser||Number(activeUser.activo)===0)return redirect(res,'/admin/login.php',{'Set-Cookie':clearCookie()});
  const page=url.pathname.split('/').pop();
  accessContext.enterWith(activeUser.rol);
  if (page==='desbloquear.php') return redirect(res,'/admin/');
  if (!canAccess(activeUser.rol,sectionForPage(page))) {
    return html(res,layout('Acceso restringido','<div class="card"><h1>Acceso restringido</h1><p>Tu rol no tiene acceso a este apartado.</p></div>',true),403);
  }
  return dispatchAdmin(req,res,url,current,page);
}

async function dispatchAdmin(req,res,url,current,page) {
  if (!page) return dashboard(res,url);
  if (page==='administracion.php') return administrationPage(req,res,url,current);
  if (page==='clientes.php') return clientsPage(req,res,url);
  if (page==='invitaciones.php') return invitationsPage(req,res);
  if (page==='descuentos.php') return discountsPage(req,res);
  if (page==='cotizaciones.php') return quotesPage(req,res,url);
  if (page==='pedidos.php') return ordersPage(req,res,url);
  if (page==='comprobante_pago.php') return paymentReceipt(res,url);
  if (page==='pagos.php') return paymentsPage(req,res,url);
  if (page==='historial_pagos.php') return paymentHistoryPage(req,res,url);
  if (page==='ver_pedido.php') return orderDetail(req,res,url);
  if (page==='diseno_pedido.php') return orderDesignImageResponse(res,url);
  if (page==='notificaciones.php') return notificationsPage(req,res);
  if (page==='finanzas.php') return financesPage(req,res,url,current);
  if (page==='finanzas_pdf.php') return writeFinancialPdf(res,url);
  if (page==='marcar_leidas.php') { await query("UPDATE notificaciones SET leida=1,fecha_leida=NOW() WHERE tipo IN ('entrega','pago','pago_retrasado')"); return redirect(res,'/admin/notificaciones.php'); }
  if (page==='pedido_pdf.php' || page==='pagos_pdf.php') {
    const order=await loadOrder(Number(url.searchParams.get('id')));
    if (!order) return redirect(res,'/admin/pedidos.php');
    return writePdf(res,order,page==='pagos_pdf.php');
  }
  return redirect(res,'/admin/');
}

export default async function handler(req,res) {
  try {
    const forwardedHost = Array.isArray(req.headers['x-forwarded-host']) ? req.headers['x-forwarded-host'][0] : req.headers['x-forwarded-host'];
    const requestHost = String(forwardedHost || req.headers.host || '').split(',')[0].trim().replace(/:\d+$/,'').toLowerCase();
    const url=new URL(req.url,`https://${requestHost||'localhost'}`);
    if (requestHost && requestHost !== CANONICAL_HOST && requestHost !== 'localhost' && requestHost !== '127.0.0.1') {
      const canonicalUrl = new URL(`${url.pathname}${url.search}`,`https://${CANONICAL_HOST}`);
      return send(res,308,'',{Location:canonicalUrl.toString(),'Cache-Control':'private, no-store'});
    }
    await ensureOrderSnapshotSchema();
    await ensurePortalSchema();
    await purgeExpiredQuotes();
    if (url.pathname==='/' || url.pathname==='/index.php') return session(req)?.user ? redirect(res,'/admin/') : login(req,res);
    if (url.pathname==='/admin') return redirect(res,'/admin/');
    if (url.pathname==='/admin/login.php') return session(req)?.user && req.method==='GET' ? redirect(res,'/admin/') : login(req,res);
    if (url.pathname.startsWith('/admin/')) return await accessContext.run(null,()=>adminHandler(req,res,url));
    return redirect(res,'/');
  } catch(error) {
    const path=String(req.url||'').split('?')[0];
    if (/(?:_pdf|comprobante_pago)\.php$/.test(path) || (path==='/admin/cotizaciones.php' && new URLSearchParams(String(req.url).split('?')[1]).has('pdf'))) {
      console.error('[pdf] generation failed',{path,code:error.code||error.name,stack:String(error.stack||"").split("\n").slice(1,5).join("\n")});
      return html(res,layout('PDF no disponible','<div class="card"><h1>No se pudo generar el PDF</h1><p>Intenta abrir el documento nuevamente. Si tu sesión terminó, vuelve a iniciar sesión.</p><a class="btn btn-primary" href="">Reintentar</a></div>'),500,{'Cache-Control':'private, no-store'});
    }
    console.error('[admin] request failed',error);
    html(res,layout('Error','<div class="card"><h1>Error del servidor</h1><p>No fue posible completar la operación. Revisa los datos e inténtalo nuevamente.</p></div>'),500);
  }
}

export { renderOrderPdfDocument, renderPaymentsPdfDocument, renderFinancialPdfDocument, discountAmountForPackage, expenseAmountForPeriod };



