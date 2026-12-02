# Messages of Update-Packages.ps1, the scheduled update (French).
@{
    'update.retry_flag_failed' = 'Impossible d''enregistrer le marqueur de nouvelle tentative : {0}'
    'update.busy'              = 'Une autre exécution de wmanager est toujours en cours ; nouvelle tentative à la prochaine connexion.'
    # {0}: wmanager and its version, {1}: update or retry (the job, not translated), {2}: the computer name
    'update.start'             = '{0} {1} sur {2}'
    'update.offline'           = 'Pas de connexion à : {0}. Exécution ignorée, nouvelle tentative à la prochaine connexion.'
    'update.deferred'          = 'Reporté à la prochaine connexion : {0}'
    'update.reboot_pending'    = 'Le système attend un redémarrage ; l''utilisateur recevra une notification.'
    'update.run_failed'        = 'Exécution interrompue : {0}'
    'update.summary'           = 'Fin : avertissements {0}, erreurs {1}.'
    # Self-update ({0} of self_update, self_installed and {2} of download_failed, self_update_failed: wmanager and its version)
    'update.self_update'                 = '{0} -> wmanager {1} : l''état de l''entreprise indique cette version ; installation depuis {2}'
    'update.self_update_group'           = '{0} -> wmanager {1} (groupe {2}) : l''état de l''entreprise indique cette version ; installation depuis {3}'
    'update.self_update_download_failed' = 'Impossible de télécharger wmanager {0} : {1}. {2} reste en place ; la prochaine mise à jour réessaiera.'
    'update.self_update_bad_hash'        = 'wmanager {0} : le fichier téléchargé a le SHA256 {1}, mais l''état de l''entreprise indique {2} ; non installé.'
    'update.self_update_not_release'     = 'le fichier n''est pas la version {0} de wmanager (wmanager\VERSION manque ou indique une autre version)'
    'update.self_update_error'           = 'Impossible de préparer wmanager {0} : {1}'
    'update.self_update_handover'        = 'Cette exécution est confiée à wmanager {0}.'
    'update.self_installed'              = '{0} installé ; cette exécution continue avec lui.'
    'update.self_install_failed'         = 'Impossible de copier {0} dans {1} : {2}'
    'update.self_update_failed'          = 'wmanager {0} ne s''est pas installé (code de sortie {1}) ; cette exécution continue avec {2}, et la prochaine mise à jour réessaiera.'
    'update.self_install_restored'       = '{0} ; la version précédente a été remise en place'
    'update.self_install_not_restored'   = '{0} ; la remise en place de la version précédente a aussi échoué ({1}) : exécutez de nouveau Provision.ps1 sur cet ordinateur'
    'update.windows_updates_later'           = 'Les mises à jour de Windows attendent la fenêtre de maintenance de l''ordinateur.'
    'update.windows_updates_none'            = 'Windows Update n''a aucune mise à jour à installer.'
    'update.windows_updates_installed'       = 'Mises à jour de Windows installées ({0}) : {1}'
    'update.windows_updates_failed'          = 'Mises à jour de Windows non installées ({0}) : {1} ; la prochaine fenêtre réessaie.'
}
