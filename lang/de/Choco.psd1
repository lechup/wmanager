# Messages of lib\Choco.ps1: Chocolatey, the package list, the default browser (German).
@{
    'choco.line_no_package'          = 'Zeile {0}: kein Paketname'
    'choco.line_bad_name'            = "Zeile {0}: ungültiger Paketname '{1}'"
    'choco.line_bad_version'         = "Zeile {0}: ungültige Version '{1}' für '{2}'"
    'choco.line_unknown_option'      = 'Zeile {0}: unbekannte Option ''{1}'' (zulässig: !noupdate, !signer="Herausgeber" sowie choco-Parameter nach dem Zeichen |)'
    'choco.line_duplicate'           = "Zeile {0}: Paket '{1}' kommt ein zweites Mal vor (zuerst in Zeile {2})"
    'choco.line_bad_signer'          = 'Zeile {0}: !signer braucht den Namen des Herausgebers, einmal, in Anführungszeichen, wenn er Leerzeichen enthält (z. B. !signer="Google LLC")'


    'choco.section'                  = '--- Chocolatey ---'
    'choco.already_installed'        = 'Chocolatey ist bereits installiert.'
    'choco.installing'               = 'Chocolatey wird von {0} installiert'
    'choco.install_failed'           = 'Die Installation von Chocolatey ist fehlgeschlagen.'
    'choco.install_no_hash'          = 'Das Installationsprogramm von Chocolatey unter {0} liegt nicht an der Adresse von Chocolatey selbst, und die Einstellungen nennen keinen SHA-256 dafür (chocolatey_install_sha256): Es wird weder geladen noch ausgeführt.'
    'choco.install_bad_signature'    = 'Das Installationsprogramm von Chocolatey von {0} ist nicht gültig von {1} signiert ({2}): nicht ausgeführt.'
    'choco.install_bad_hash'         = 'Das Installationsprogramm von Chocolatey von {0} stimmt nicht mit dem SHA-256 aus den Einstellungen überein (es hat {1}): nicht ausgeführt.'
    'choco.installed'                = 'Chocolatey installiert.'
    'choco.too_old'                  = 'Chocolatey {0} ist zu alt, Aktualisierung auf 2.x.'
    'choco.version_required'         = 'Chocolatey 2.x ist erforderlich, installiert ist {0}.'
    'choco.upgraded'                 = 'Chocolatey auf {0} aktualisiert.'
    'choco.source_disabled'          = 'Quelle {0} deaktiviert.'
    'choco.source_failed'            = 'Quelle {0} konnte nicht festgelegt werden (Code {1})'
    'choco.source_set'               = 'Quelle {0}: {1} (Priorität {2}).'

    # {1}: one of the choco.action_* texts, the subject of the sentence
    'choco.needs_restart'            = '{0} : {1} erfordert einen Neustart.'
    'choco.action_failed'            = '{0} : {1} ist fehlgeschlagen (Code {2}), Details im lokalen Protokoll.'
    'choco.action_install'           = 'Installation'
    'choco.action_install_version'   = 'Installation der Version {0}'
    'choco.action_upgrade'           = 'Aktualisierung'

    # A download whose checksum doesn't match the package, checked by its signature instead (Invoke-WmChocoPackage)
    'choco.checksum_pinned'          = '{0}: die heruntergeladene Datei passt nicht zur Prüfsumme der festgelegten Version {1}: unter der Adresse liegt jetzt eine andere Version, daher nicht installiert (eine festgelegte Version ist nur die Datei dieser Version).'
    'choco.checksum_own'             = '{0}: die heruntergeladene Datei passt nicht zur Prüfsumme nach | in der Liste: nicht installiert.'
    'choco.checksum_no_signer'       = '{0}: die heruntergeladene Datei passt nicht zur Prüfsumme des Pakets (oft eine neue Version unter derselben Adresse, bevor das Paket aktualisiert ist; das nächste Update versucht es erneut). Mit !signer="Herausgeber" in seiner Zeile der Liste prüft wmanager stattdessen die Signatur der Datei.'
    'choco.checksum_check_signature' = '{0}: {1} passt nicht zur Prüfsumme des Pakets; stattdessen wird die Signatur von {2} geprüft.'
    'choco.signature_no_file'        = '{0}: die zu prüfende Datei ist nicht mehr da ({1}), und ihre Adresse ist unbekannt.'
    'choco.signature_download_failed' = '{0}: die zu prüfende Datei konnte nicht von {1} geladen werden: {2}'
    'choco.signature_bad'            = '{0}: {1} ist nicht gültig von {2} signiert ({3}): nicht installiert.'
    'choco.signature_ok'             = '{0}: {1} ist von {2} signiert: Installation mit seiner eigenen Prüfsumme.'
    'choco.signature_check_failed'   = '{0}: die Signatur von {1} konnte nicht geprüft werden: {2}'

    'choco.packages_section'         = '--- Pakete ({0} auf der Liste) ---'
    'choco.running_version_deferred' = '{0}: Das Programm wird ausgeführt, Versionswechsel zurückgestellt.'
    'choco.version_set'              = '{0}: Version {1} festgelegt.'
    'choco.version_pinned'           = '{0}: Version {1} fixiert.'
    'choco.pin_removed'              = '{0}: Fixierung der Version aufgehoben.'
    'choco.package_installed'        = '{0}: installiert.'
    'choco.running_upgrade_deferred' = '{0}: Das Programm wird ausgeführt, Aktualisierung bis zur nächsten Anmeldung zurückgestellt.'
    'choco.package_upgraded'         = '{0}: aktualisiert von {1}.'

    'choco.browser_missing'          = '{0} ist nicht installiert ({1}), Festlegen des Standardbrowsers wird übersprungen.'
    'choco.browser_set'              = '{0} als Standardbrowser für neue Konten festgelegt.'
    'choco.browser_dism_failed'      = 'DISM hat den Standardbrowser nicht festgelegt (Code {0}): {1}'
}
