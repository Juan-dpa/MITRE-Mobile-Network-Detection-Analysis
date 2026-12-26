param(
    [Parameter(Mandatory = $true)][string]$Entrada,
    [Parameter(Mandatory = $true)][string]$Salida
)

$ErrorActionPreference = 'Stop'
$excel = $null
$libro = $null

function Enlazar-Numero {
    param($Celda, [string]$Hoja, [string]$Referencia)
    $origen = "'$Hoja'!$Referencia"
    $Celda.Formula = "=IF(ISNUMBER($origen),$origen,`"`")"
}

function Columna-Excel {
    param([int]$Indice)
    $nombre = ''
    while ($Indice -gt 0) {
        $Indice--
        $nombre = [char](65 + ($Indice % 26)) + $nombre
        $Indice = [math]::Floor($Indice / 26)
    }
    return $nombre
}

function Crear-Grafico {
    param($Hoja, [int]$FilaInicio, [int]$FilaFinal,
          [string]$ColumnaSnort, [string]$ColumnaSuricata,
          [double]$Izquierda, [double]$Arriba, [string]$Titulo,
          [bool]$TasaDeteccion)
    $objeto = $Hoja.ChartObjects().Add($Izquierda, $Arriba, 480, 250)
    $grafico = $objeto.Chart
    $grafico.ChartType = 51 # columnas agrupadas
    $grafico.HasTitle = $true
    $grafico.ChartTitle.Text = $Titulo
    foreach ($par in @(@('Snort',$ColumnaSnort),@('Suricata',$ColumnaSuricata))) {
        $serie = $grafico.SeriesCollection().NewSeries()
        $serie.Name = $par[0]
        $serie.XValues = $Hoja.Range("A${FilaInicio}:A${FilaFinal}")
        $serie.Values = $Hoja.Range("$($par[1])${FilaInicio}:$($par[1])${FilaFinal}")
    }
    $grafico.HasLegend = $true
    $grafico.Axes(2).MinimumScale = 0
    if ($TasaDeteccion) { $grafico.Axes(2).MaximumScale = 1 }
    $grafico.Axes(2).TickLabels.NumberFormatLocal = '0%'
}

try {
    $ruta = (Resolve-Path -LiteralPath $Entrada).Path
    $hash = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash
    if ($hash -ne '275ABB9584D377F4394814F79C3630F0AAD658FB6AD21EDAD1FC0B61FF8B0432') {
        throw "El libro ha cambiado ($hash); revisar antes de rehacer el resumen."
    }
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $excel.ScreenUpdating = $false
    $libro = $excel.Workbooks.Open($ruta, 0, $false)
    Start-Sleep -Seconds 5
    if ($libro.Worksheets.Count -ne 24) { throw 'Se esperaban 24 pestañas integradas' }
    $libro.Worksheets.Item('Resumen IDS').Delete()
    $resumen = $libro.Worksheets.Add($libro.Worksheets.Item(1))
    $resumen.Name = 'Resumen IDS'

    $resumen.Columns.Item('A').ColumnWidth = 9
    $resumen.Columns.Item('B').ColumnWidth = 27
    foreach ($letra in @('C','D','E','F','I','J','K','L')) {
        $resumen.Columns.Item($letra).ColumnWidth = 14
    }
    foreach ($letra in @('G','H')) { $resumen.Columns.Item($letra).ColumnWidth = 18 }
    $resumen.Columns.Item('M').ColumnWidth = 3
    $resumen.Range('A1:L1').Merge()
    $resumen.Range('A1').Value2 = 'Resultados IDS Mobile · Snort y Suricata'
    $resumen.Range('A1').Font.Bold = $true
    $resumen.Range('A1').Font.Size = 18
    $resumen.Range('A2:L2').Merge()
    $resumen.Range('A2').Value2 = 'Comparación de RS1–RS9 en cuatro umbrales de prioridad; FG/PA y optimización Mobile pendientes.'
    $resumen.Range('A2').WrapText = $true
    $resumen.Rows.Item(2).RowHeight = 28

    foreach ($par in @(@('A3:B3','A4:B4','Filas académicas de ataque'),
                      @('D3:E3','D4:E4','PCAP de ataque únicos'),
                      @('G3:H3','G4:H4','PCAP benignos'),
                      @('J3:K3','J4:K4','Flujos benignos'))) {
        $resumen.Range($par[0]).Merge()
        $resumen.Range($par[1]).Merge()
        $etiqueta = $par[0].Split(':')[0]
        $valor = $par[1].Split(':')[0]
        $resumen.Range($etiqueta).Value2 = $par[2]
        $resumen.Range($etiqueta).Font.Bold = $true
        $resumen.Range($valor).Font.Bold = $true
        $resumen.Range($valor).Font.Size = 14
    }
    Enlazar-Numero $resumen.Range('A4') 'T2 (At) S<=4, FG>=1' 'D28'
    $resumen.Range('D4').Value2 = 33
    $resumen.Range('G4').Value2 = 537
    Enlazar-Numero $resumen.Range('J4') 'Tabla 3 (Legítimo)' 'B3'
    $resumen.Range('J4').NumberFormatLocal = '#.##0'
    foreach ($par in @(
        @('A5','Detección = filas académicas con alertas / 36. FPR = flujos benignos alertados / 101.441.'),
        @('A6','Las alertas cuentan eventos; un mismo flujo benigno puede generar varias. Los 537 PCAP benignos se evalúan como una población agregada.'),
        @('A7','RS3/RS6/RS8/RS9 son uniones de ejecuciones separadas. Talos en Suricata incluye solo las reglas compatibles; no equivale al paquete Snort completo.')
    )) {
        $fila = [int]($par[0] -replace '[^0-9]','')
        $resumen.Range("A${fila}:L${fila}").Merge()
        $resumen.Range($par[0]).Value2 = $par[1]
        $resumen.Range($par[0]).WrapText = $true
        $resumen.Rows.Item($fila).RowHeight = 28
    }

    $reglas = @(
        'Talos Registered', 'ET Open', 'Talos + ET Open',
        'Talos CD', 'ET Open CD', 'Talos CD + ET Open CD',
        'Echap Mobile', 'Talos + ET Open + Echap',
        'Talos CD + ET Open CD + Echap'
    )
    $niveles = @(
        @{ Fila=10; Texto='Prioridad <= 4 (todas)'; T4='T4 (Rend) S<=4, FG>=1'; Base=3 },
        @{ Fila=44; Texto='Prioridad <= 3'; T4='T4 (Rend) S<=3, FG>=2'; Base=15 },
        @{ Fila=78; Texto='Prioridad <= 2'; T4='T4 (Rend) S<=2, FG>=3'; Base=27 },
        @{ Fila=112; Texto='Prioridad <= 1'; T4='T4 (Rend) S<=1, FG>=4'; Base=39 }
    )
    $cabeceras = @('RS','Conjunto de reglas','Filas detectadas Snort',
        'Filas detectadas Suricata','Detección Snort','Detección Suricata',
        'Alertas benignas Snort','Alertas benignas Suricata',
        'Flujos benignos alertados Snort','Flujos benignos alertados Suricata',
        'FPR Snort','FPR Suricata')
    foreach ($nivel in $niveles) {
        $inicio = $nivel.Fila
        $cabecera = $inicio + 1
        $primera = $inicio + 2
        $ultima = $inicio + 10
        $resumen.Range("A${inicio}:L${inicio}").Merge()
        $resumen.Cells.Item($inicio,1).Value2 = $nivel.Texto
        $resumen.Cells.Item($inicio,1).Font.Bold = $true
        $resumen.Cells.Item($inicio,1).Font.Size = 13
        $resumen.Range("A${inicio}:L${inicio}").Interior.ColorIndex = 23
        $resumen.Range("A${inicio}:L${inicio}").Font.ColorIndex = 2
        $resumen.Rows.Item($inicio).RowHeight = 25
        for ($c = 1; $c -le 12; $c++) { $resumen.Cells.Item($cabecera,$c).Value2 = $cabeceras[$c-1] }
        $resumen.Range("A${cabecera}:L${cabecera}").Font.Bold = $true
        $resumen.Range("A${cabecera}:L${cabecera}").WrapText = $true
        $resumen.Range("A${cabecera}:L${cabecera}").Interior.ColorIndex = 15
        $resumen.Rows.Item($cabecera).RowHeight = 54
        for ($rs = 1; $rs -le 9; $rs++) {
            $fila = $cabecera + $rs
            $colSnort = [char](65 + $rs)
            $colSuricata = [char](74 + $rs)
            $resumen.Cells.Item($fila,1).Value2 = "RS$rs"
            $resumen.Cells.Item($fila,2).Value2 = $reglas[$rs-1]
            Enlazar-Numero $resumen.Cells.Item($fila,3) $nivel.T4 "${colSnort}7"
            Enlazar-Numero $resumen.Cells.Item($fila,4) $nivel.T4 "${colSuricata}7"
            Enlazar-Numero $resumen.Cells.Item($fila,5) $nivel.T4 "${colSnort}17"
            Enlazar-Numero $resumen.Cells.Item($fila,6) $nivel.T4 "${colSuricata}17"
            Enlazar-Numero $resumen.Cells.Item($fila,7) 'Tabla 3 (Legítimo)' "${colSnort}$($nivel.Base+1)"
            Enlazar-Numero $resumen.Cells.Item($fila,8) 'Tabla 3 (Legítimo)' "${colSuricata}$($nivel.Base+1)"
            Enlazar-Numero $resumen.Cells.Item($fila,9) 'Tabla 3 (Legítimo)' "${colSnort}$($nivel.Base+5)"
            Enlazar-Numero $resumen.Cells.Item($fila,10) 'Tabla 3 (Legítimo)' "${colSuricata}$($nivel.Base+5)"
            Enlazar-Numero $resumen.Cells.Item($fila,11) 'Tabla 3 (Legítimo)' "${colSnort}$($nivel.Base+7)"
            Enlazar-Numero $resumen.Cells.Item($fila,12) 'Tabla 3 (Legítimo)' "${colSuricata}$($nivel.Base+7)"
        }
        $resumen.Range("C${primera}:D${ultima}").NumberFormatLocal = '0'
        $resumen.Range("G${primera}:J${ultima}").NumberFormatLocal = '#.##0'
        $resumen.Range("E${primera}:F${ultima}").NumberFormatLocal = '0,00%'
        $resumen.Range("K${primera}:L${ultima}").NumberFormatLocal = '0,00%'
        $arriba = $resumen.Cells.Item($inicio+12,1).Top
        Crear-Grafico $resumen $primera $ultima 'E' 'F' 5 $arriba "Detección de ataques · $($nivel.Texto)" $true
        Crear-Grafico $resumen $primera $ultima 'K' 'L' 510 $arriba "Tasa de flujos benignos alertados (FPR) · $($nivel.Texto)" $false
    }

    # La vista por técnica usa el umbral más inclusivo. Se muestran los
    # porcentajes ya calculados por T2 y el tamaño de cada grupo académico.
    $resumen.Range('A147:L147').Merge()
    $resumen.Range('A147').Value2 = 'Cobertura por técnica · prioridad <= 4'
    $resumen.Range('A147').Font.Bold = $true
    $resumen.Range('A147').Font.Size = 13
    $resumen.Range('A147:L147').Interior.ColorIndex = 23
    $resumen.Range('A147:L147').Font.ColorIndex = 2
    $resumen.Range('A148:L148').Merge()
    $resumen.Range('A148').Value2 = 'Porcentaje de filas académicas detectadas dentro de cada técnica; el número de filas figura en C. Los otros umbrales están en sus respectivas T2.'
    $resumen.Range('A148').WrapText = $true
    $resumen.Rows.Item(148).RowHeight = 30
    foreach ($par in @(@(150,151,152,'Snort',37,10),
                      @(162,163,164,'Suricata',40,64))) {
        $filaMotor = [int]$par[0]
        $filaCabecera = [int]$par[1]
        $primeraTecnica = [int]$par[2]
        $resumen.Range("A${filaMotor}:L${filaMotor}").Merge()
        $resumen.Cells.Item($filaMotor,1).Value2 = $par[3]
        $resumen.Range("A${filaMotor}:L${filaMotor}").Font.Bold = $true
        $resumen.Range("A${filaMotor}:L${filaMotor}").Interior.ColorIndex = $par[4]
        foreach ($cab in @(@(1,'Técnica'),@(2,'Descripción'),@(3,'Filas'))) {
            $resumen.Cells.Item($filaCabecera,$cab[0]).Value2 = $cab[1]
        }
        for ($rs = 1; $rs -le 9; $rs++) {
            $resumen.Cells.Item($filaCabecera,3+$rs).Value2 = "RS$rs"
        }
        $resumen.Range("A${filaCabecera}:L${filaCabecera}").Font.Bold = $true
        $resumen.Range("A${filaCabecera}:L${filaCabecera}").Interior.ColorIndex = 15
        for ($i = 0; $i -lt 8; $i++) {
            $fila = $primeraTecnica + $i
            $origen = 3 + $i
            $resumen.Cells.Item($fila,1).Formula = "='T2 (At) S<=4, FG>=1'!B$origen"
            $resumen.Cells.Item($fila,2).Formula = "='T2 (At) S<=4, FG>=1'!C$origen"
            Enlazar-Numero $resumen.Cells.Item($fila,3) 'T2 (At) S<=4, FG>=1' "D$origen"
            for ($rs = 0; $rs -lt 9; $rs++) {
                $columna = Columna-Excel ([int]$par[5]+$rs*6)
                Enlazar-Numero $resumen.Cells.Item($fila,4+$rs) 'T2 (At) S<=4, FG>=1' "${columna}${origen}"
            }
        }
        $ultimaTecnica = $primeraTecnica + 7
        $resumen.Range("D${primeraTecnica}:L${ultimaTecnica}").NumberFormatLocal = '0%'
    }

    $resumen.Activate()
    $resumen.Range('A1').Select()
    try { $excel.ActiveWindow.Zoom = 80 } catch { }
    $libro.SaveAs($Salida, 51)
    Write-Output "RESUMEN_AMPLIADO=1 HOJAS=$($libro.Worksheets.Count) GRAFICOS=$($resumen.ChartObjects().Count)"
}
finally {
    if ($libro) { $libro.Close($false) }
    if ($excel) { $excel.Quit() }
}
