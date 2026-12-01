# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (French).
@{

    'managed.groups_unknown_key'         = "groups.psd1 : clé inconnue '{0}' (autorisées : Default, Computers)"
    'managed.groups_computers_not_table' = "groups.psd1 : Computers doit être une table @{{ 'NOM' = @('groupe') }}"
    'managed.groups_empty_computer'      = 'groups.psd1 : nom d''ordinateur vide'
    'managed.groups_bad_group'           = "groups.psd1 : nom de groupe non valide '{0}'"

    'managed.common_list'                = 'liste commune'
    'managed.package_group_replaces'     = 'Package {0} : l''entrée du groupe {1} remplace celle de la liste commune.'
    'managed.package_conflict'           = "Le package {0} est décrit différemment dans '{1}' et '{2}' ; utilisation de l'entrée de '{1}'."
    'managed.unknown_period'             = "fréquence inconnue '{0}'"
    'managed.at_bad'                     = 'wmanager-at : ''{0}'' n''est pas une heure comme 18:00, Mon-Fri 18:00 ou Mon,Wed 07:30 (noms de jours anglais)'
    'managed.at_twice'                   = 'plus d''une ligne wmanager-at'
    'managed.at_hourly'                  = 'une tâche horaire tourne chaque heure : wmanager-at est pour les tâches quotidiennes et hebdomadaires'
    'managed.at_weekly_day'              = 'wmanager-at : ''{0}'' : une tâche hebdomadaire nomme un jour, p. ex. Fri 17:00'
    'managed.job_first_time'             = 'La tâche {0} tourne à {1} : la première fois à ce moment-là.'
    'managed.event_none'                 = 'un script d''événement nomme son événement dans une ligne "# wmanager-event: network" (network, wake, lock, unlock, ou un journal et un ID d''événement)'
    'managed.event_bad'                  = 'wmanager-event : ''{0}'' n''est ni network, wake, lock, unlock, ni un journal et un ID d''événement comme System 7040 [source]'
    'managed.event_twice'                = 'wmanager-event : ''{0}'' figure deux fois'
    'managed.event_gap_bad'              = 'wmanager-event-gap : ''{0}'' n''est pas un nombre de minutes de 0 à 1440'
    'managed.event_gap_twice'            = 'plus d''une ligne wmanager-event-gap'


    'managed.file_error'                 = '{0} : {1}'

    'managed.no_source'                  = 'wmanager-agent n''est pas installé.'
    'managed.agent_refused'              = 'wmanager-agent a refusé la copie de l''état : {0}'
    'managed.agent_no_state'             = 'Aucun état vérifié par wmanager-agent : {0}'
    'managed.agent_state'                = 'État {0} de l''entreprise (liste des administrateurs {1}), tel que wmanager-agent l''a vérifié : {2} fichiers.'
    'managed.agent_no_copy'              = 'Aucun état de l''entreprise vérifié par wmanager-agent : rien n''en est exécuté.'
    'managed.agent_waiting'              = 'wmanager-agent n''a encore appliqué aucun état de l''entreprise (l''ordinateur vient d''être inscrit, ou l''état ne le nomme pas encore) : rien à exécuter.'
    'managed.inventory_failed'           = 'L''inventaire n''a pas pu lire {0} : {1}'
    'managed.agent_settings'             = 'Les paramètres de l''état {0} de l''entreprise sont utilisés.'
    'managed.agent_settings_none'        = 'Pas encore d''état de l''entreprise : les valeurs par défaut sont utilisées jusqu''à ce qu''il en arrive un.'
    'managed.agent_settings_last'        = 'La copie de wmanager-agent n''a pas d''état pour l''instant : les paramètres du dernier état appliqué sont utilisés.'
    'managed.agent_source_password'      = 'La source de paquets {0} désigne pour son mot de passe le secret {1}, qui n''est pas ici maintenant (le provisionnement ne s''exécute pas en tant que SYSTEM, à qui appartiennent les valeurs, ou l''agent ne l''a pas) : la source reste telle quelle jusqu''à une exécution qui l''a.'
    'managed.agent_secrets_problem'      = 'wmanager-agent ne peut pas donner ici les valeurs des secrets ({0}) : elles appartiennent à SYSTEM, pour les exécutions planifiées de wmanager. Ici, un script qui en déclare un ne s''exécute pas, et une source de paquets dont le mot de passe en est un reste telle quelle.'
    'managed.computer_groups'            = 'Groupes de l''ordinateur {0} : {1}.'
    'managed.computer_no_groups'         = 'L''ordinateur {0} n''appartient à aucun groupe (liste commune uniquement).'
    'managed.group_no_files'             = 'Le groupe {0} n''a aucun fichier dans l''état de l''entreprise.'

    'managed.scripts_section'            = '--- Scripts de groupe ---'
    'managed.no_scripts'                 = 'Aucun script pour les groupes de cet ordinateur.'
    'managed.script_unchanged'           = '{0} : inchangé.'
    'managed.script_starting'            = '{0} : démarrage.'
    'managed.retry_next_update'          = 'nouvelle tentative à la prochaine mise à jour'
    'managed.retry_after_hours'          = 'nouvelle tentative dans {0} h ou après modification du script'
    'managed.script_timeout'             = '{0} : délai dépassé ({1} min), arrêté ; {2}.'
    'managed.script_exit_code'           = '{0} : terminé avec le code de sortie {1} ; {2}.'
    'managed.script_done_reboot'         = '{0} : terminé, un redémarrage est nécessaire.'
    'managed.script_done'                = '{0} : terminé.'
    'managed.scripts_state_failed'       = 'Impossible d''enregistrer l''état des scripts : {0}'

    'managed.jobs_state_failed'          = 'Impossible d''enregistrer l''état des travaux : {0}'
    'managed.job_starting'               = 'Travail {0} ({1}) : démarrage.'
    'managed.job_timeout'                = 'Travail {0} : délai dépassé ({1} min), arrêté.'
    'managed.job_exit_code'              = 'Travail {0} : terminé avec le code de sortie {1}.'
    'managed.job_done'                   = 'Travail {0} : terminé.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)
    'managed.version_unknown_key'      = 'version.psd1 : clé inconnue ''{0}'' (autorisées : Version, Url, Sha256, Groups)'
    'managed.version_missing'          = 'version.psd1 : {0} manque (une version demande Version, Url et Sha256)'
    'managed.version_bad_tag'          = 'version.psd1 : {0} n''est pas une version de wmanager comme v0.2.0 : {1}'
    'managed.version_bad_url'          = 'version.psd1 : {0} doit être une adresse https:// ou un chemin (C:\..., \\serveur\partage\...) : {1}'
    'managed.version_bad_hash'         = 'version.psd1 : {0} n''est pas un SHA256 (64 chiffres hexadécimaux)'
    'managed.version_bad_group'        = 'version.psd1 : nom de groupe non valide dans Groups : ''{0}'''
    'managed.version_groups_not_table' = 'version.psd1 : Groups doit donner à chaque groupe ses propres Version, Url et Sha256'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets : ''{0}'' n''est pas un nom de secret (lettres, chiffres et _, commençant par une lettre, 64 au plus)'
    'managed.secret_missing'             = 'la configuration de cet ordinateur n''a pas de secret {0} (Secrets dans provision.config.psd1)'
    'managed.script_not_run'             = '{0} : non exécuté : {1} ; {2}.'
    'managed.job_not_run'                = 'Travail {0} : non exécuté : {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as : ''{0}'' n''est ni user ni system'
    'managed.run_as_twice'               = 'wmanager-run-as apparaît plus d''une fois'
    'managed.sessions_failed'            = 'Les utilisateurs connectés ne peuvent pas être lus, donc les scripts et travaux exécutés en tant qu''utilisateur attendent : {0}'
}
