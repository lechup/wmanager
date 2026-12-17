# The v1.4 trial of Dell's catalog (CatalogPC.xml, what Dell Command | Update reads): a model's BIOS updates, their
# versions, paths and the system ids they are for. Its parameter: a part of the model's name.
param([string]$Model = '5490')
$x = New-Object Xml.XmlDocument
$x.Load('C:\wm-e2e\CatalogPC.xml')
$ns = New-Object Xml.XmlNamespaceManager($x.NameTable)
$ns.AddNamespace('d', $x.DocumentElement.NamespaceURI)
"base: " + $x.DocumentElement.baseLocation
$q = "//d:SoftwareComponent[d:ComponentType/@value='BIOS'][.//d:Model/d:Display[contains(., '$Model')]]"
$bios = $x.SelectNodes($q, $ns)
"BIOS entries for '$Model': " + $bios.Count
foreach ($b in $bios | Select-Object -First 3) {
    $ids = @($b.SupportedSystems.Brand.Model | ForEach-Object { $_.systemID + '=' + $_.Display.'#cdata-section' }) -join ','
    '{0} | {1} | {2} | {3} | {4} | {5}' -f $b.Name.Display.'#cdata-section', $b.vendorVersion, $b.releaseDate, $b.path, $b.hashMD5, $ids
}
