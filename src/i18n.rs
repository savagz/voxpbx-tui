use std::fmt::Display;

use serde::{Deserialize, Serialize};

/// Idioma activo de la interfaz. Se guarda en `Config.ui.language` y se cambia
/// en caliente desde el panel de configuración: no requiere reiniciar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Es,
    En,
}

impl Lang {
    pub fn toggle(self) -> Self {
        match self {
            Lang::Es => Lang::En,
            Lang::En => Lang::Es,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Lang::Es => "ES",
            Lang::En => "EN",
        }
    }
}

/// Catálogo de textos de la interfaz. Cada variante es un punto de texto visible
/// en la TUI; `t()` devuelve la cadena (o plantilla con `{}`) en el idioma activo.
/// Deliberadamente plano (sin namespaces): un enum único es más fácil de
/// grep-ear que un árbol de módulos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    // -- help bar --
    HbNotice,
    HbView,
    HbNavigate,
    HbExtension,
    HbCapture,
    HbFollow,
    HbConfig,
    HbHelp,
    HbQuit,
    HbBack,
    HbSequence,
    HbClear,
    HbRecording,

    // -- ventana de ayuda --
    HelpTitle,
    HelpClose,
    HelpSectionGlobal,
    HelpChangeView,
    HelpOpenConfig,
    HelpTop,
    HelpFollow,
    HelpFilter,
    HelpCapture,
    HelpSequence,
    HelpBack,
    HelpClear,

    // -- header --
    HeaderTitle,
    HeaderNode,
    HeaderCaptureStopped,
    HeaderCaptureFault,

    // -- estado AMI --
    ConnDisconnected,
    ConnConnecting,
    ConnConnected,
    ConnLoginFailed,

    // -- sidebar / pestañas --
    SidebarConfigure,
    TabOverview,
    TabCalls,
    TabExtensions,
    TabQueues,
    TabSipTrace,

    // -- overview --
    OverviewPanelTitle,
    OverviewAmiLink,
    OverviewState,
    OverviewStartup,
    OverviewInProgress,
    OverviewCalls,
    OverviewWaitingCoreStatus,
    GaugeMemory,
    GaugeDisk,
    OverviewCaptureDownTemplate,
    OverviewCaptureDisabled,
    OverviewCapturingTemplate,

    // -- calls --
    CallsTitle,
    CallsChannelsTemplate,
    ColChannel,
    ColState,
    ColContext,
    ColDuration,

    // -- extensions --
    ExtTitle,
    ExtRegisteredTemplate,
    ColExtension,
    ColStatus,

    // -- queues --
    QueuesTitle,
    QueuesWaitingTemplate,
    ColQueue,
    ColLoggedIn,
    ColAvailable,
    ColWaiting,

    // -- sip trace --
    SipOutOfService,
    SipCaptureDisabledTemplate,
    SipCheckInterface,
    SipOpenConfigHint,
    SipAllExtensions,
    SipNoSipPlate,
    SipBlindTemplate,
    SipNoMatchesPlate,
    SipNoMatchesTemplate,
    SipMixPlate,
    SipRecordingFooter,
    ColTime,
    ColSource,
    ColDestination,
    ColMessage,
    SipFollowing,
    SipPaused,
    SipFooterStatusTemplate,
    SipFooterTemplate,
    SipDetailTitle,
    SipNoPackets,
    SipVerdictFaultTemplate,
    SipVerdictNoticeTemplate,
    SipVerdictOk,
    SipDiagnosisTemplate,
    SipPackets,
    SipCalls,
    SipNoResponse,
    SipSequenceTemplate,
    SipLadderHint,
    SipCallGone,

    // -- análisis SIP --
    AnNoTraffic,
    AnFailedTemplate,
    AnRegRejectedTemplate,
    AnRegShortenedTemplate,
    AnCanceledTemplate,
    AnNoFinalTemplate,
    AnAuthCredentials,
    AnAuthSilent,
    AnAuthLoopTemplate,
    AnAckMissingTemplate,
    AnPddTemplate,
    AnRetransTemplate,
    AnPacketLossTemplate,

    // -- captura --
    CapUnsupportedLinkTemplate,

    // -- panel de configuración: campos --
    FieldHost,
    FieldPort,
    FieldUser,
    FieldSecret,
    FieldInterface,
    FieldPorts,
    FieldEnabled,
    FieldLanguage,
    HintHost,
    HintPort,
    HintUser,
    HintSecret,
    HintInterface,
    HintPorts,
    HintEnabled,
    HintLanguage,
    SetupEnabledOn,
    SetupEnabledOff,

    // -- panel de configuración: validación y avisos --
    SetupErrHostEmpty,
    SetupErrPortInvalidTemplate,
    SetupErrPortZero,
    SetupErrUserEmpty,
    SetupErrSecretMissingTemplate,
    SetupErrSipPortInvalidTemplate,
    SetupErrNoSipPorts,
    SetupErrNoInterface,
    SetupNothingToInstall,
    SetupChecksUpdated,

    // -- panel de configuración: dibujo --
    SetupTitleFirstRun,
    SetupTitleEdit,
    SetupStripeFirstRun,
    SetupStripeEdit,
    SetupUnknownInterface,
    SetupDetectedTemplate,
    SetupNoPackageManager,
    SetupDepsTitle,
    ProbeIdleTitle,
    ProbeRunningTitle,
    ProbeOkTitle,
    ProbeFailedTitle,
    ProbeIdleText,
    ProbeRunningText,
    ProbeOkText,
    SetupKeySave,
    SetupKeyTest,
    SetupKeyRecheck,
    SetupKeyFix,
    SetupKeyShowSecret,
    SetupKeyCancel,

    // -- dependencias --
    DepCapturePermission,
    DepIfacesVisibleTemplate,
    DepLibNoResponseTemplate,
    DepHeadersStatic,
    DepHeadersPkgConfig,
    DepHeadersPresent,
    DepHeadersSdk,
    DepHeadersMissing,
    DepInstallManuallyTemplate,
    DepNoInterface,
    DepCanCaptureTemplate,
    DepRootNoOpenTemplate,
    DepNoOpenTemplate,
    IfaceAll,
    IfaceNoAddress,

    // -- guardado / remediación --
    ConfigSavedTemplate,
    ConfigSaveFailedTemplate,
    ConfigUnreadableTemplate,
    FixReturnPrompt,
    FixOk,
    FixFailed,
    FixCouldNotRunTemplate,

    // -- config en disco --
    ConfigErrReadTemplate,
    ConfigErrInvalidTemplate,
    ConfigErrCreateDirTemplate,
    ConfigErrSerialize,
    ConfigErrWriteTemplate,
    ConfigErrNoUserDir,
    ConfigErrPermsTemplate,
    ConfigFileHeaderTemplate,

    // -- AMI --
    AmiTimeoutConnectTemplate,
    AmiLoginTimeout,
    AmiClosedDuringLogin,
    AmiLoginRejectedTemplate,
}

pub fn t(lang: Lang, key: Key) -> &'static str {
    let (es, en) = pair(key);
    match lang {
        Lang::Es => es,
        Lang::En => en,
    }
}

/// Rellena los `{}` de una plantilla en orden. Se arma partiendo la plantilla
/// (no con `replacen` sucesivos) para que un argumento que traiga `{}` no se
/// coma el lugar del siguiente.
pub fn tf(lang: Lang, key: Key, args: &[&dyn Display]) -> String {
    let mut out = String::new();
    let mut args = args.iter();
    let mut parts = t(lang, key).split("{}").peekable();
    while let Some(part) = parts.next() {
        out.push_str(part);
        if parts.peek().is_some()
            && let Some(arg) = args.next()
        {
            out.push_str(&arg.to_string());
        }
    }
    out
}

fn pair(key: Key) -> (&'static str, &'static str) {
    use Key::*;
    match key {
        HbNotice => (" AVISO ", " NOTICE "),
        HbView => ("vista", "view"),
        HbNavigate => ("navegar", "navigate"),
        HbExtension => ("extensión", "extension"),
        HbCapture => ("captura", "capture"),
        HbFollow => ("seguir", "follow"),
        HbConfig => ("config", "settings"),
        HbHelp => ("ayuda", "help"),
        HbQuit => ("salir", "quit"),
        HbBack => ("volver", "back"),
        HbSequence => ("secuencia", "sequence"),
        HbClear => ("limpiar", "clear"),
        HbRecording => ("● GRABANDO", "● RECORDING"),

        HelpTitle => ("ayuda · atajos", "help · shortcuts"),
        HelpClose => ("cualquier tecla cierra", "any key closes"),
        HelpSectionGlobal => ("global", "global"),
        HelpChangeView => ("cambiar de vista", "switch view"),
        HelpOpenConfig => ("abrir la configuración", "open the settings"),
        HelpTop => ("ir al principio", "go to the top"),
        HelpFollow => ("seguir lo último", "follow the latest"),
        HelpFilter => ("filtrar por extensión", "filter by extension"),
        HelpCapture => ("iniciar o detener captura", "start or stop capture"),
        HelpSequence => ("secuencia de la llamada", "call sequence"),
        HelpBack => ("volver a la lista", "back to the list"),
        HelpClear => ("vaciar la lista", "clear the list"),

        HeaderTitle => ("voxpbx · unidad de control asterisk", "voxpbx · asterisk control unit"),
        HeaderNode => ("NODO ", "NODE "),
        HeaderCaptureStopped => ("DETENIDA", "STOPPED"),
        HeaderCaptureFault => ("FALLA", "FAULT"),

        ConnDisconnected => ("desconectado", "disconnected"),
        ConnConnecting => ("conectando…", "connecting…"),
        ConnConnected => ("conectado", "connected"),
        ConnLoginFailed => ("login rechazado", "login rejected"),

        SidebarConfigure => (" CONFIGURAR", " CONFIGURE"),
        TabOverview => ("Resumen", "Overview"),
        TabCalls => ("Llamadas", "Calls"),
        TabExtensions => ("Extensiones", "Extensions"),
        TabQueues => ("Colas", "Queues"),
        TabSipTrace => ("SIP Trace", "SIP Trace"),

        OverviewPanelTitle => ("central asterisk", "asterisk exchange"),
        OverviewAmiLink => ("ENLACE AMI  ", "AMI LINK    "),
        OverviewState => ("ESTADO      ", "STATUS      "),
        OverviewStartup => ("ARRANQUE    ", "STARTUP     "),
        OverviewInProgress => ("EN CURSO    ", "ACTIVE      "),
        OverviewCalls => ("  llamadas", "  calls"),
        OverviewWaitingCoreStatus => (
            "Esperando CoreStatus del manager…",
            "Waiting for CoreStatus from the manager…",
        ),
        GaugeMemory => ("memoria", "memory"),
        GaugeDisk => ("disco", "disk"),
        OverviewCaptureDownTemplate => (
            " captura caída: {}  ·  [C] revisar configuración",
            " capture down: {}  ·  [C] review settings",
        ),
        OverviewCaptureDisabled => (
            " análisis desactivado  ·  [C] activar",
            " analysis disabled  ·  [C] enable",
        ),
        OverviewCapturingTemplate => (" capturando en {} · puertos {}", " capturing on {} · ports {}"),

        CallsTitle => ("llamadas activas", "active calls"),
        CallsChannelsTemplate => ("{} canales", "{} channels"),
        ColChannel => ("CANAL", "CHANNEL"),
        ColState => ("ESTADO", "STATE"),
        ColContext => ("CONTEXTO", "CONTEXT"),
        ColDuration => ("DURACIÓN", "DURATION"),

        ExtTitle => ("extensiones", "extensions"),
        ExtRegisteredTemplate => ("{}/{} registradas", "{}/{} registered"),
        ColExtension => ("EXTENSIÓN", "EXTENSION"),
        ColStatus => ("ESTADO", "STATUS"),

        QueuesTitle => ("colas", "queues"),
        QueuesWaitingTemplate => ("{} en espera", "{} waiting"),
        ColQueue => ("COLA", "QUEUE"),
        ColLoggedIn => ("LOGUEADOS", "LOGGED IN"),
        ColAvailable => ("DISPONIBLES", "AVAILABLE"),
        ColWaiting => ("ESPERANDO", "WAITING"),

        SipOutOfService => ("sip trace · fuera de servicio", "sip trace · out of service"),
        SipCaptureDisabledTemplate => ("Captura deshabilitada: {}", "Capture disabled: {}"),
        SipCheckInterface => (
            "Verificá que la interfaz configurada exista y que el binario tenga permisos de captura.",
            "Check that the configured interface exists and that the binary has capture permissions.",
        ),
        SipOpenConfigHint => (
            " abre la configuración: ahí se re-chequea libpcap y se aplican los permisos (F10).",
            " opens the settings: libpcap is rechecked and permissions are applied there (F10).",
        ),
        SipAllExtensions => ("todas las extensiones", "all extensions"),
        SipNoSipPlate => (" SIN SIP ", " NO SIP "),
        SipBlindTemplate => (
            " {} paquetes pasaron el filtro ({}) pero ninguno es SIP legible: revisá los puertos, o el tráfico está cifrado (TLS).",
            " {} packets passed the filter ({}) but none is readable SIP: check the ports, or the traffic is encrypted (TLS).",
        ),
        SipNoMatchesPlate => (" SIN COINCIDENCIAS ", " NO MATCHES "),
        SipNoMatchesTemplate => (
            " ext {} [{}] (IP según AMI: {}) no aparece en los {} paquetes capturados. F cambia de extensión.",
            " ext {} [{}] (IP per AMI: {}) does not appear in the {} captured packets. F switches extension.",
        ),
        SipMixPlate => (" MEZCLA ", " MIX "),
        SipRecordingFooter => ("● GRABANDO · S detiene", "● RECORDING · S stops"),
        ColTime => ("HORA", "TIME"),
        ColSource => ("ORIGEN", "SOURCE"),
        ColDestination => ("DESTINO", "DESTINATION"),
        ColMessage => ("MENSAJE", "MESSAGE"),
        SipFollowing => ("siguiendo (G)", "following (G)"),
        SipPaused => ("detenido (G sigue)", "paused (G follows)"),
        SipFooterStatusTemplate => (
            "{} · {} · {} vistos / {} SIP · {} en lista · {} · ↵ secuencia · L limpiar",
            "{} · {} · {} seen / {} SIP · {} listed · {} · ↵ sequence · L clear",
        ),
        SipFooterTemplate => (
            "{} paquetes · {} · ↵ secuencia · L limpiar",
            "{} packets · {} · ↵ sequence · L clear",
        ),
        SipDetailTitle => ("detalle del mensaje", "message detail"),
        SipNoPackets => ("Sin paquetes capturados todavía.", "No packets captured yet."),
        SipVerdictFaultTemplate => ("FALLA: {}", "FAULT: {}"),
        SipVerdictNoticeTemplate => ("AVISO: {}", "NOTICE: {}"),
        SipVerdictOk => (
            "Sin fallas detectadas en la ventana capturada.",
            "No faults detected in the captured window.",
        ),
        SipDiagnosisTemplate => ("diagnóstico · ext {}", "diagnosis · ext {}"),
        SipPackets => ("PAQUETES ", "PACKETS "),
        SipCalls => ("   LLAMADAS ", "   CALLS "),
        SipNoResponse => ("sin respuesta", "no response"),
        SipSequenceTemplate => ("secuencia · {}", "sequence · {}"),
        SipLadderHint => ("↑↓ moverse · Esc volver a la lista", "↑↓ move · Esc back to the list"),
        SipCallGone => (
            "Esta llamada ya no tiene paquetes en el buffer.",
            "This call no longer has packets in the buffer.",
        ),

        AnNoTraffic => (
            "No se capturó tráfico SIP de la extensión durante la ventana de captura (posible extensión caída, sin registro activo, o interfaz/filtro de captura incorrectos).",
            "No SIP traffic from the extension was captured during the capture window (extension possibly down, no active registration, or wrong capture interface/filter).",
        ),
        AnFailedTemplate => ("{}: falló con {} {}", "{}: failed with {} {}"),
        AnRegRejectedTemplate => ("REGISTER: rechazado con {}", "REGISTER: rejected with {}"),
        AnRegShortenedTemplate => (
            "REGISTER: aceptado por {}s en vez de los {}s pedidos (se re-registrará antes)",
            "REGISTER: accepted for {}s instead of the {}s requested (it will re-register sooner)",
        ),
        AnCanceledTemplate => (
            "{}: cancelada por el llamante a los {}s",
            "{}: canceled by the caller after {}s",
        ),
        AnNoFinalTemplate => (
            "{}: sin respuesta final tras {}s (posible timeout, extensión inalcanzable, o la llamada seguía sonando al cerrar la captura)",
            "{}: no final response after {}s (possible timeout, unreachable extension, or the call was still ringing when the capture ended)",
        ),
        AnAuthCredentials => ("credenciales rechazadas", "credentials rejected"),
        AnAuthSilent => ("nunca envía Authorization", "never sends Authorization"),
        AnAuthLoopTemplate => (
            "{}: bucle de autenticación, {} desafíos 401/407, {}",
            "{}: authentication loop, {} 401/407 challenges, {}",
        ),
        AnAckMissingTemplate => (
            "INVITE: 200 OK nunca confirmado con ACK, {}s de espera ({} transmisión(es) de la respuesta)",
            "INVITE: 200 OK never confirmed with ACK, {}s waited ({} transmission(s) of the response)",
        ),
        AnPddTemplate => (
            "INVITE: {}s hasta el primer {} (umbral {}s, Tabla 2/E.721)",
            "INVITE: {}s until the first {} (threshold {}s, Table 2/E.721)",
        ),
        AnRetransTemplate => ("{} retransmisiones de {} en {}s", "{} retransmissions of {} in {}s"),
        AnPacketLossTemplate => ("posible pérdida de paquetes ({})", "possible packet loss ({})"),

        CapUnsupportedLinkTemplate => (
            "capa de enlace no soportada en {} (DLT {}{}). Elegí otra interfaz.",
            "unsupported link layer on {} (DLT {}{}). Choose another interface.",
        ),

        FieldHost => ("HOST ASTERISK", "ASTERISK HOST"),
        FieldPort => ("PUERTO AMI", "AMI PORT"),
        FieldUser => ("USUARIO AMI", "AMI USER"),
        FieldSecret => ("CONTRASEÑA AMI", "AMI PASSWORD"),
        FieldInterface => ("INTERFAZ DE CAPTURA", "CAPTURE INTERFACE"),
        FieldPorts => ("PUERTOS SIP", "SIP PORTS"),
        FieldEnabled => ("ANÁLISIS SIP", "SIP ANALYSIS"),
        FieldLanguage => ("IDIOMA", "LANGUAGE"),
        HintHost => (
            "IP o nombre del servidor Asterisk (manager.conf)",
            "IP or name of the Asterisk server (manager.conf)",
        ),
        HintPort => (
            "puerto del Asterisk Manager Interface (5038 por defecto)",
            "Asterisk Manager Interface port (5038 by default)",
        ),
        HintUser => (
            "usuario de manager.conf con permisos de lectura",
            "manager.conf user with read permissions",
        ),
        HintSecret => (
            "se guarda con permisos 0600; la variable de entorno la pisa",
            "stored with 0600 permissions; the environment variable overrides it",
        ),
        HintInterface => (
            "←/→ cicla las interfaces detectadas; elegí aquella por la que pasa el SIP",
            "←/→ cycles the detected interfaces; pick the one carrying the SIP traffic",
        ),
        HintPorts => ("lista separada por comas, ej. 5060,5061", "comma-separated list, e.g. 5060,5061"),
        HintEnabled => (
            "ESPACIO activa o desactiva la captura de paquetes SIP",
            "SPACE turns SIP packet capture on or off",
        ),
        HintLanguage => (
            "←/→ cambia el idioma de la interfaz; se aplica al guardar",
            "←/→ switches the interface language; applied on save",
        ),
        SetupEnabledOn => ("ACTIVO", "ENABLED"),
        SetupEnabledOff => ("DETENIDO", "DISABLED"),

        SetupErrHostEmpty => (
            "El host de Asterisk no puede quedar vacío.",
            "The Asterisk host cannot be empty.",
        ),
        SetupErrPortInvalidTemplate => ("Puerto AMI inválido: '{}'.", "Invalid AMI port: '{}'."),
        SetupErrPortZero => ("El puerto AMI no puede ser 0.", "The AMI port cannot be 0."),
        SetupErrUserEmpty => (
            "El usuario de AMI no puede quedar vacío.",
            "The AMI user cannot be empty.",
        ),
        SetupErrSecretMissingTemplate => (
            "Falta la contraseña de AMI (o exportá {}).",
            "The AMI password is missing (or export {}).",
        ),
        SetupErrSipPortInvalidTemplate => ("Puerto SIP inválido: '{}'.", "Invalid SIP port: '{}'."),
        SetupErrNoSipPorts => (
            "Indicá al menos un puerto SIP (ej. 5060).",
            "Enter at least one SIP port (e.g. 5060).",
        ),
        SetupErrNoInterface => (
            "Elegí una interfaz de captura o desactivá el análisis SIP.",
            "Choose a capture interface or disable SIP analysis.",
        ),
        SetupNothingToInstall => (
            "No hay nada que instalar: los chequeos están en verde.",
            "Nothing to install: all checks are green.",
        ),
        SetupChecksUpdated => (
            "Chequeos de dependencias actualizados.",
            "Dependency checks updated.",
        ),

        SetupTitleFirstRun => ("puesta en marcha · conexión asterisk", "first run · asterisk connection"),
        SetupTitleEdit => ("configuración · conexión asterisk", "settings · asterisk connection"),
        SetupStripeFirstRun => (
            "PRIMER ARRANQUE — CARGÁ LOS DATOS DEL MANAGER DE ASTERISK",
            "FIRST RUN: ENTER THE ASTERISK MANAGER DETAILS",
        ),
        SetupStripeEdit => (
            "LOS CAMBIOS SE APLICAN EN CALIENTE AL GUARDAR",
            "CHANGES ARE APPLIED LIVE ON SAVE",
        ),
        SetupUnknownInterface => ("desconocida", "unknown"),
        SetupDetectedTemplate => ("   {}  ({} detectadas)", "   {}  ({} detected)"),
        SetupNoPackageManager => ("sin gestor", "no package manager"),
        SetupDepsTitle => ("dependencias del análisis sip", "sip analysis dependencies"),
        ProbeIdleTitle => ("prueba de conexión", "connection test"),
        ProbeRunningTitle => ("probando…", "testing…"),
        ProbeOkTitle => ("conexión verificada", "connection verified"),
        ProbeFailedTitle => ("conexión rechazada", "connection rejected"),
        ProbeIdleText => (
            "F5 conecta y hace login contra AMI con estos datos, sin tocar la sesión actual.",
            "F5 connects and logs in to AMI with these details, without touching the current session.",
        ),
        ProbeRunningText => ("Conectando al manager…", "Connecting to the manager…"),
        ProbeOkText => ("Login aceptado por Asterisk.", "Login accepted by Asterisk."),
        SetupKeySave => ("guardar", "save"),
        SetupKeyTest => ("probar", "test"),
        SetupKeyRecheck => ("rechequear", "recheck"),
        SetupKeyFix => ("reparar", "fix"),
        SetupKeyShowSecret => ("ver clave", "show password"),
        SetupKeyCancel => ("cancelar", "cancel"),

        DepCapturePermission => ("PERMISO DE CAPTURA", "CAPTURE PERMISSION"),
        DepIfacesVisibleTemplate => ("{} interfaces visibles", "{} interfaces visible"),
        DepLibNoResponseTemplate => ("libpcap no responde: {}", "libpcap is not responding: {}"),
        DepHeadersStatic => (
            "no hace falta: libpcap enlazada en el binario",
            "not needed: libpcap is linked into the binary",
        ),
        DepHeadersPkgConfig => ("pkg-config encuentra libpcap", "pkg-config finds libpcap"),
        DepHeadersPresent => ("pcap.h presente", "pcap.h present"),
        DepHeadersSdk => ("provistos por el SDK del sistema", "provided by the system SDK"),
        DepHeadersMissing => (
            "faltan los headers de libpcap (pcap.h)",
            "libpcap headers are missing (pcap.h)",
        ),
        DepInstallManuallyTemplate => (
            "{} — instalá libpcap con el gestor de paquetes de tu distro",
            "{}: install libpcap with your distro's package manager",
        ),
        DepNoInterface => ("todavía no elegiste interfaz", "no interface selected yet"),
        DepCanCaptureTemplate => ("se puede capturar en {}", "capture works on {}"),
        DepRootNoOpenTemplate => (
            "corriendo como root pero {} no abre: {}",
            "running as root but {} does not open: {}",
        ),
        DepNoOpenTemplate => ("{} no abre: {}", "{} does not open: {}"),
        IfaceAll => ("todas las interfaces", "all interfaces"),
        IfaceNoAddress => ("sin dirección", "no address"),

        ConfigSavedTemplate => ("Configuración guardada en {}", "Settings saved to {}"),
        ConfigSaveFailedTemplate => ("No se pudo guardar: {}", "Could not save: {}"),
        ConfigUnreadableTemplate => ("Config existente ilegible: {}", "Existing config is unreadable: {}"),
        FixReturnPrompt => ("-- ENTER para volver al panel --", "-- ENTER to return to the panel --"),
        FixOk => ("Comando ejecutado correctamente.", "Command ran successfully."),
        FixFailed => (
            "El comando terminó con error (ver la salida arriba).",
            "The command exited with an error (see the output above).",
        ),
        FixCouldNotRunTemplate => ("No se pudo ejecutar el comando: {}", "Could not run the command: {}"),

        ConfigErrReadTemplate => ("no se pudo leer la config en {}", "could not read the config at {}"),
        ConfigErrInvalidTemplate => ("config inválida en {}", "invalid config at {}"),
        ConfigErrCreateDirTemplate => ("no se pudo crear {}", "could not create {}"),
        ConfigErrSerialize => ("no se pudo serializar la config", "could not serialize the settings"),
        ConfigErrWriteTemplate => ("no se pudo escribir {}", "could not write {}"),
        ConfigErrNoUserDir => (
            "no se pudo resolver el directorio de config del usuario",
            "could not resolve the user config directory",
        ),
        ConfigErrPermsTemplate => ("no se pudo aplicar 0600 a {}", "could not apply 0600 to {}"),
        ConfigFileHeaderTemplate => (
            "# Generado por voxpbx-tui. Contiene el secret de AMI: permisos 0600.\n# Para no guardar el secret en disco, dejalo vacío y exportá {}.\n\n",
            "# Generated by voxpbx-tui. Contains the AMI secret: 0600 permissions.\n# To keep the secret off disk, leave it empty and export {}.\n\n",
        ),

        AmiTimeoutConnectTemplate => ("timeout conectando a {}:{}", "timeout connecting to {}:{}"),
        AmiLoginTimeout => (
            "timeout esperando respuesta de Login",
            "timeout waiting for the Login response",
        ),
        AmiClosedDuringLogin => (
            "AMI cerró la conexión durante Login",
            "AMI closed the connection during Login",
        ),
        AmiLoginRejectedTemplate => ("login AMI rechazado: {}", "AMI login rejected: {}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tf_rellena_en_orden_y_no_reinterpreta_argumentos_con_llaves() {
        assert_eq!(tf(Lang::En, Key::ExtRegisteredTemplate, &[&3, &"{}"]), "3/{} registered");
        assert_eq!(tf(Lang::Es, Key::ExtRegisteredTemplate, &[&3, &5]), "3/5 registradas");
    }

    #[test]
    fn el_idioma_se_alterna_y_se_serializa_en_minusculas() {
        assert_eq!(Lang::Es.toggle(), Lang::En);
        assert_eq!(Lang::En.toggle(), Lang::Es);
        assert_eq!(toml::to_string(&Wrapper { lang: Lang::En }).unwrap().trim(), "lang = \"en\"");
    }

    #[derive(Serialize)]
    struct Wrapper {
        lang: Lang,
    }
}
