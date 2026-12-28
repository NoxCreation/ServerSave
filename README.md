<p align="center">
  <img src="assets/icon.svg" width="110" alt="Logo de ServerSave">
</p>

<h1 align="center">ServerSave</h1>

<p align="center"><strong>Todo su servidor en una ventana.</strong></p>

<p align="center">
  <a href="https://github.com/NoxCreation/ServerSave/releases/latest">Descargar para Windows</a> |
  <a href="https://noxcreation.dev">NOX Creation</a> |
  <a href="LICENSE">Licencia GPL-3.0</a>
</p>

ServerSave guarda en su PC copias de su servidor (VPS) y le permite administrarlo sin memorizar comandos. Es una aplicación gratuita y de código abierto para Windows, disponible en español e inglés.

![Pantalla de inicio con las copias de las bases de datos y de los archivos](assets/capturas/copias.webp)

## Por qué usarlo

- **Si el servidor desaparece mañana, lo importante sigue en su PC.** Las copias se hacen solas y solo descargan lo que cambió.
- **No instala un programa propio en el servidor.** Se conecta por SSH, como lo haría usted.
- **Los cambios delicados tienen vuelta atrás.** Si una configuración de nginx, una regla del cortafuegos o un cambio de SSH sale mal, todo vuelve a como estaba.
- **Reúne en un lugar lo que hoy hace en varios:** terminal, archivos, Docker, dominios, certificados, correo y seguridad.

## Qué puede hacer

### Guardar

- **Copias de archivos.** Las carpetas que elija y los proyectos de Docker. Busca cambios cada 6 horas.
- **Copias de bases de datos PostgreSQL.** Las compara cada 15 minutos mientras sus sitios siguen funcionando.
- **Puntos de restauración.** Vuelva a ver un archivo o una base de datos como estaba ese día. Conserva los 24 más recientes y uno por día durante 30 días.
- **Visor de datos.** Abra una base de datos como si fuera una hoja de cálculo: busque, ordene, corrija filas o ejecute SQL.

### Publicar

- **Docker.** Inicie, detenga y reinicie contenedores, lea sus registros en vivo y limpie lo que ya no se usa.
- **nginx.** Cree y edite sitios con formularios. Cada cambio se prueba antes de aplicarse.
- **Certbot.** Ponga HTTPS en sus sitios con certificados gratuitos de Let's Encrypt.
- **GitHub.** Vea sus repositorios, publíquelos en el servidor y active despliegues automáticos.
- **Cloudflare y Hostinger.** Administre dominios, DNS y el propio VPS desde la misma ventana.

### Vigilar

- **Monitor.** Procesador, memoria, discos, red, contenedores y visitas en tiempo real.
- **Mapa.** Qué dominio lleva a qué programa, qué base de datos usa y qué está roto o expuesto a internet.
- **Espacio en disco.** Qué ocupa el disco, carpeta por carpeta, y una limpieza que muestra la lista exacta antes de eliminar.

![Monitor con el estado del servidor en tiempo real](assets/capturas/monitor.webp)

### Proteger

- **Acceso SSH.** Quién tiene clave, quién entró y quién lo intentó. Cambie el puerto o prohíba las contraseñas con vuelta atrás automática, y bloquee intentos repetidos con fail2ban.
- **Cortafuegos.** Reglas en una tabla, con ufw, firewalld, nftables o iptables.
- **Trivy.** Busca fallos de seguridad conocidos, configuraciones riesgosas y contraseñas olvidadas en archivos.
- **Actualizaciones.** Vea qué cambia y qué se detendrá un momento antes de instalar.

### Trabajar

- **Asistente de IA.** Pídale con sus palabras que encuentre un problema, revise la seguridad o publique un proyecto. Usa el servicio que usted conecte, como DeepSeek u otro compatible con la API de ChatGPT.
- **Explorador de archivos.** Edite, suba y descargue archivos del servidor como si estuvieran en su PC.
- **Terminal.** Una consola del servidor o de un contenedor, con varias pestañas.
- **Correo.** Lea y responda todas sus cuentas en un lugar. Si su servidor usa BillionMail, encuentra sus buzones solo.

![Asistente resolviendo un problema del servidor paso a paso](assets/capturas/asistente.webp)

## Empezar

1. **Instale la aplicación.** Descargue el instalador de la [última versión](https://github.com/NoxCreation/ServerSave/releases/latest) y ejecútelo. No necesita permisos de administrador.
2. **Agregue su servidor.** Escriba la dirección, el usuario y la contraseña o clave SSH. Compare la huella que se muestra con la de su servidor antes de aceptarla.
3. **Elija qué copiar.** Marque sus carpetas, proyectos y bases de datos. Desde ahí, las copias se hacen solas.

El instalador todavía no está firmado, así que Windows puede mostrar un aviso. Elija **Más información** y luego **Ejecutar de todas formas**.

### Requisitos

- Windows 10 u 11 de 64 bits.
- Un servidor Linux al que pueda entrar por SSH.
- Para certificados, cortafuegos, acceso SSH y otras tareas de administración: usuario root o sudo sin contraseña.

## Seguridad y privacidad

- **Sus contraseñas y tokens** se guardan en el Administrador de credenciales de Windows, nunca en un archivo de configuración.
- **El asistente no recibe las credenciales guardadas en la aplicación.** De forma predeterminada, pide su aprobación antes de cambiar algo.
- **Lo que usted le escribe al asistente y lo que él lee del servidor** se envía al servicio de IA que usted eligió. Si un archivo contiene una contraseña escrita de forma poco habitual, podría incluirse.
- **Las copias en su PC no están cifradas** y pueden contener datos sensibles. Guárdelas en una unidad protegida.

## Límites

- Las copias de bases de datos son solo para PostgreSQL. No incluyen roles, permisos ni objetos grandes.
- Una base de datos se restaura en otra vacía, que usted crea antes. Nunca se escribe encima de datos existentes.
- No emite certificados comodín.
- El correo de Outlook.com no funciona, porque ya no acepta contraseñas. Gmail, Yahoo e iCloud piden una contraseña de aplicación.

## Compilar desde el código

Necesita Rust, Node.js, pnpm y las herramientas de compilación de C++ de Visual Studio.

```powershell
git clone https://github.com/NoxCreation/ServerSave
cd ServerSave
pnpm install
pnpm tauri build
```

El instalador queda en `target/release/bundle/nsis`. Para trabajar con recarga en vivo, use `pnpm tauri dev`.

## Ayuda

¿Encontró un problema o tiene una idea? Cuéntelo en [Issues](https://github.com/NoxCreation/ServerSave/issues).

## Licencia

ServerSave es software libre bajo la licencia [GPL-3.0](LICENSE): puede usarlo, estudiarlo, cambiarlo y compartirlo. Si distribuye su versión, debe seguir siendo libre.

Copyright (C) 2026 [NOX Creation](https://noxcreation.dev)
