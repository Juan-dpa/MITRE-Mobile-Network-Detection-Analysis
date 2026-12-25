param(
    [Parameter(Mandatory = $true)][string]$Entrada,
    [Parameter(Mandatory = $true)][string]$Salida
)

$ErrorActionPreference = 'Stop'
$excel = $null
$libro = $null
$duplicadas = @(
    'Tabla 3 - Suricata',
    'Suricata T2 P4 FG1', 'Suricata T4 P4 FG1', 'Suricata T5 P4 FG1',
    'Suricata T2 P3 FG2', 'Suricata T4 P3 FG2', 'Suricata T5 P3 FG2',
    'Suricata T2 P2 FG3', 'Suricata T4 P2 FG3', 'Suricata T5 P2 FG3',
    'Suricata T2 P1 FG4', 'Suricata T4 P1 FG4', 'Suricata T5 P1 FG4',
    'Suricata T2 FG5', 'Suricata T4 FG5', 'Suricata T5 FG5',
    'Tabla 2 - Suricata', '(A) Ataques Suricata', '(B) Legitimo Suricata'
)

try {
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $libro = $excel.Workbooks.Open((Resolve-Path -LiteralPath $Entrada).Path, 0, $false)
    Start-Sleep -Seconds 5
    if ($libro.Worksheets.Count -ne 43) { throw 'La etapa de fusión debe tener 43 hojas' }
    foreach ($nombre in $duplicadas) {
        $libro.Worksheets.Item($nombre).Delete()
        Write-Output "RETIRADA $nombre"
    }
    if ($libro.Worksheets.Count -ne 24) { throw 'El libro final debe tener 24 hojas' }

    # En la primera tabla legítima, las fórmulas FG/PA que leían una celda
    # vacía mostraban 0. Un cero solo debe aparecer si hay un dato numérico
    # real en la entrada NGFW; las demás tablas NGFW siguen pendientes.
    $legitimo = $libro.Worksheets.Item('Tabla 3 (Legítimo)')
    for ($indice = 20; $indice -le 23; $indice++) {
        $col = [char](64 + $indice)
        foreach ($fila in @(4,6,7,8)) {
            $celda = $legitimo.Cells.Item($fila,$indice)
            $referencia = $celda.Formula.Substring(1)
            $celda.Formula = '=IF(ISNUMBER({0}),{0},"")' -f $referencia
        }
        $legitimo.Cells.Item(9,$indice).Formula = '=IF(ISNUMBER({0}8),$B$3-{0}8,"")' -f $col
        $legitimo.Cells.Item(10,$indice).Formula = '=IF(AND(ISNUMBER({0}8),$B$3>0),{0}8/$B$3,"")' -f $col
        $legitimo.Cells.Item(11,$indice).Formula = '=IF(ISNUMBER({0}10),1-{0}10,"")' -f $col
    }

    # Una sola ficha de ataque debe describir ambos replays. Los encabezados
    # RS de Tabla 2 y T2 reciben el motor explícito, como ya ocurre en las
    # hojas crudas y en T3/T4/T5.
    $ataques = $libro.Worksheets.Item('(A) Ataques')
    $ataques.Range('Z2').Value2 = 'ANÁLISIS DE DETECCIONES DEL PCAP (Snort y Suricata)'
    for ($fila = 3; $fila -le 38; $fila++) {
        $celda = $ataques.Cells.Item($fila,26)
        $celda.Value2 = $celda.Value2.Replace('Matriz IDS Snort completa', 'Matrices IDS Snort y Suricata completas')
    }
    $tab2 = $libro.Worksheets.Item('Tabla 2 - Ataques detec (Imple)')
    foreach ($par in @(@($tab2,1,6,51,5),
                      @($libro.Worksheets.Item('T2 (At) S<=4, FG>=1'),1,7,61,6),
                      @($libro.Worksheets.Item('T2 (At) S<=3, FG>=2'),1,7,61,6),
                      @($libro.Worksheets.Item('T2 (At) S<=2, FG>=3'),1,7,61,6),
                      @($libro.Worksheets.Item('T2 (At) S<=1, FG>=4'),1,7,61,6))) {
        $hoja = $par[0]
        for ($rs = 0; $rs -lt 9; $rs++) {
            $snort = $hoja.Cells.Item([int]$par[1],[int]$par[2]+$rs*[int]$par[4])
            $suricata = $hoja.Cells.Item([int]$par[1],[int]$par[3]+$rs*[int]$par[4])
            if ($snort.Value2 -match '^RS[1-9]') { $snort.Value2 = 'Snort ' + $snort.Value2 }
            if ($suricata.Value2 -match '^RS[1-9]') { $suricata.Value2 = 'Suricata ' + $suricata.Value2 }
        }
    }
    $libro.SaveAs($Salida, 51)
    Write-Output 'HOJAS_FINALES=24'
}
finally {
    if ($libro) { $libro.Close($false) }
    if ($excel) { $excel.Quit() }
}
