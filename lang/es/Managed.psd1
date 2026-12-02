# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Spanish).
@{


    'managed.common_list'                = 'lista común'
    'managed.package_group_replaces'     = 'Paquete {0}: la entrada del grupo {1} sustituye a la de la lista común.'
    'managed.package_conflict'           = 'El paquete {0} está descrito de forma distinta en ''{1}'' y ''{2}''; se usa la entrada de ''{1}''.'
    'managed.unknown_period'             = 'frecuencia desconocida ''{0}'''
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' no es una hora como 18:00, Mon-Fri 18:00 o Mon,Wed 07:30 (nombres de días en inglés)'
    'managed.at_twice'                   = 'más de una línea wmanager-at'
    'managed.at_hourly'                  = 'un trabajo horario se ejecuta cada hora: wmanager-at es para trabajos diarios y semanales'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': un trabajo semanal indica un día, p. ej. Fri 17:00'
    'managed.job_first_time'             = 'El trabajo {0} se ejecuta a las {1}: la primera vez entonces.'
    'managed.event_none'                 = 'un script de evento nombra su evento en una línea "# wmanager-event: network" (network, wake, lock, unlock, o un registro y un ID de evento)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' no es network, wake, lock, unlock ni un registro y un ID de evento como System 7040 [origen]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' aparece dos veces'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' no es un número de minutos de 0 a 1440'
    'managed.event_gap_twice'            = 'más de una línea wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent no está instalado.'
    'managed.agent_refused'              = 'wmanager-agent rechazó la copia del estado: {0}'
    'managed.agent_no_state'             = 'Ningún estado verificado por wmanager-agent: {0}'
    'managed.agent_state'                = 'Estado {0} de la empresa (lista de administradores {1}), tal como lo verificó wmanager-agent: {2} archivos.'
    'managed.agent_no_copy'              = 'Ningún estado de la empresa verificado por wmanager-agent: no se ejecuta nada de él.'
    'managed.agent_waiting'              = 'wmanager-agent aún no ha aplicado ningún estado de la empresa (el equipo se acaba de inscribir, o el estado aún no lo nombra): nada que ejecutar.'
    'managed.inventory_failed'           = 'El inventario no pudo leer {0}: {1}'
    'managed.agent_settings'             = 'Se usa la configuración del estado {0} de la empresa.'
    'managed.agent_settings_none'        = 'Aún no hay estado de la empresa: se usan los valores predeterminados hasta que llegue uno.'
    'managed.agent_settings_last'        = 'La copia de wmanager-agent no tiene estado ahora: se usa la configuración del último estado aplicado.'
    'managed.agent_source_password'      = 'El origen de paquetes {0} indica para su contraseña el secreto {1}, que ahora no está aquí (el aprovisionamiento no se ejecuta como SYSTEM, a quien pertenecen los valores, o el agente no lo tiene): el origen se queda como está hasta una ejecución que lo tenga.'
    'managed.agent_secrets_problem'      = 'wmanager-agent no puede dar aquí los valores de los secretos ({0}): pertenecen a SYSTEM, para las ejecuciones programadas de wmanager. Aquí un script que declara uno no se ejecuta, y un origen de paquetes cuya contraseña es uno se queda como está.'
    'managed.computer_groups'            = 'Grupos del equipo {0}: {1}.'
    'managed.computer_no_groups'         = 'El equipo {0} no pertenece a ningún grupo (solo la lista común).'
    'managed.group_no_files'             = 'El grupo {0} no tiene archivos en el estado de la empresa.'

    'managed.scripts_section'            = '--- Scripts de grupo ---'
    'managed.no_scripts'                 = 'No hay scripts para los grupos de este equipo.'
    'managed.script_unchanged'           = '{0}: sin cambios.'
    'managed.script_starting'            = '{0}: iniciando.'
    'managed.retry_next_update'          = 'se reintentará en la próxima actualización'
    'managed.retry_after_hours'          = 'se reintentará dentro de {0} h o cuando cambie el script'
    'managed.script_timeout'             = '{0}: tiempo de espera agotado ({1} min), detenido; {2}.'
    'managed.script_exit_code'           = '{0}: terminó con el código de salida {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: completado; es necesario reiniciar.'
    'managed.script_done'                = '{0}: completado.'
    'managed.scripts_state_failed'       = 'No se puede guardar el estado de los scripts: {0}'

    'managed.jobs_state_failed'          = 'No se puede guardar el estado de los trabajos: {0}'
    'managed.job_starting'               = 'Trabajo {0} ({1}): iniciando.'
    'managed.job_timeout'                = 'Trabajo {0}: tiempo de espera agotado ({1} min), detenido.'
    'managed.job_exit_code'              = 'Trabajo {0}: terminó con el código de salida {1}.'
    'managed.job_done'                   = 'Trabajo {0}: completado.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' no es un nombre de secreto (letras, dígitos y _, empezando por una letra, 64 como máximo)'
    'managed.secret_missing'             = 'la configuración de este equipo no tiene el secreto {0} (Secrets en provision.config.psd1)'
    'managed.script_not_run'             = '{0}: no se ejecutó: {1}; {2}.'
    'managed.job_not_run'                = 'Trabajo {0}: no se ejecutó: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' no es ni user ni system'
    'managed.run_as_twice'               = 'wmanager-run-as aparece más de una vez'
    'managed.sessions_failed'            = 'No se pueden leer los usuarios con sesión iniciada, así que los scripts y trabajos que se ejecutan como usuario esperan: {0}'
    'profiles.removed'                       = 'Se quitó el perfil {0} {1}: su script {2} ya no es de este equipo.'
    'profiles.remove_failed'                 = 'No se quitó el perfil {0} {1} ({2}); la próxima ejecución lo intenta de nuevo.'
    'profiles.read_failed'                   = 'El registro de los perfiles de red que creó wmanager no se lee ({0}); ahora no se quita ninguno.'
}
