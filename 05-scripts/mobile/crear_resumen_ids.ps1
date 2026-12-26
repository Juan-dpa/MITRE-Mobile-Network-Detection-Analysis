param(
    [Parameter(Mandatory = $true)][string]$Entrada,
    [Parameter(Mandatory = $true)][string]$Salida
)

$ErrorActionPreference = 'Stop'
$excel = $null
$libro = $null

try {
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $libro = $excel.Workbooks.Open((Resolve-Path -LiteralPath $Entrada).Path, 0, $false)
    Start-Sleep -Seconds 2

    # Las tablas de pruning Mobile aún no se han generado. Los números de
    # esta región eran valores fijos ICS y los gráficos apuntaban a ellos.
    $t5 = @(
        'T5 (Pru) S<=4,FG>=1', 'T5 (Pru) S<=3,FG>=2',
        'T5 (Pru) S<=2,FG>=3', 'T5 (Pru) S<=1,FG>=4', 'T5 (Pru) FG>=5',
        'Suricata T5 P4 FG1', 'Suricata T5 P3 FG2',
        'Suricata T5 P2 FG3', 'Suricata T5 P1 FG4', 'Suricata T5 FG5'
    )
    foreach ($nombre in $t5) {
        $hoja = $libro.Worksheets.Item($nombre)
        $hoja.Range('B62:AG198').ClearContents()
        $graficos = $hoja.ChartObjects()
        if ($null -ne $graficos) {
            for ($i = $graficos.Count; $i -ge 1; $i--) {
                $graficos.Item($i).Delete()
            }
        }
    }

    $resumen = $libro.Worksheets.Add($libro.Worksheets.Item(1))
    $resumen.Name = 'Resumen IDS'
    $resumen.Range('A1').Value2 = 'Comparación IDS Mobile'
    $resumen.Range('A2').Value2 = 'Detección: 36 filas académicas de ataque. FPR: 101.441 flujos benignos. Cada RS es una unión de resultados de ejecuciones separadas.'
    $resumen.Range('A1').Font.Bold = $true
    $resumen.Range('A1').Font.Size = 18
    $resumen.Range('A2:V2').Merge()
    $resumen.Range('A2').WrapText = $true
    $resumen.Rows.Item(2).RowHeight = 32
    $resumen.Columns.Item('A').ColumnWidth = 11
    foreach ($columna in @('B','C','D','E')) { $resumen.Columns.Item($columna).ColumnWidth = 19 }

    $niveles = @(
        @{ Umbral = 'Prioridad <= 4'; Snort = 'T4 (Rend) S<=4, FG>=1'; Suricata = 'Suricata T4 P4 FG1' },
        @{ Umbral = 'Prioridad <= 3'; Snort = 'T4 (Rend) S<=3, FG>=2'; Suricata = 'Suricata T4 P3 FG2' },
        @{ Umbral = 'Prioridad <= 2'; Snort = 'T4 (Rend) S<=2, FG>=3'; Suricata = 'Suricata T4 P2 FG3' },
        @{ Umbral = 'Prioridad <= 1'; Snort = 'T4 (Rend) S<=1, FG>=4'; Suricata = 'Suricata T4 P1 FG4' }
    )
    $inicio = 5
    foreach ($nivel in $niveles) {
        $resumen.Cells.Item($inicio, 1).Value2 = $nivel.Umbral
        $resumen.Cells.Item($inicio, 1).Font.Bold = $true
        $cabecera = $inicio + 1
        $resumen.Cells.Item($cabecera, 1).Value2 = 'Ruleset'
        $resumen.Cells.Item($cabecera, 2).Value2 = 'Detección Snort'
        $resumen.Cells.Item($cabecera, 3).Value2 = 'Detección Suricata'
        $resumen.Cells.Item($cabecera, 4).Value2 = 'FPR Snort'
        $resumen.Cells.Item($cabecera, 5).Value2 = 'FPR Suricata'
        $resumen.Range("A${cabecera}:E${cabecera}").Font.Bold = $true
        for ($rs = 1; $rs -le 9; $rs++) {
            $fila = $cabecera + $rs
            $origenCol = [char](65 + $rs)
            $resumen.Cells.Item($fila, 1).Value2 = "RS$rs"
            $resumen.Cells.Item($fila, 2).Formula = "=IF(ISNUMBER('$($nivel.Snort)'!${origenCol}17),'$($nivel.Snort)'!${origenCol}17,`"`" )"
            $resumen.Cells.Item($fila, 3).Formula = "=IF(ISNUMBER('$($nivel.Suricata)'!${origenCol}17),'$($nivel.Suricata)'!${origenCol}17,`"`" )"
            $resumen.Cells.Item($fila, 4).Formula = "=IF(ISNUMBER('$($nivel.Snort)'!${origenCol}19),'$($nivel.Snort)'!${origenCol}19,`"`" )"
            $resumen.Cells.Item($fila, 5).Formula = "=IF(ISNUMBER('$($nivel.Suricata)'!${origenCol}19),'$($nivel.Suricata)'!${origenCol}19,`"`" )"
        }
        $primera = $cabecera + 1
        $ultima = $cabecera + 9
        $resumen.Range("B${primera}:E${ultima}").NumberFormatLocal = '0,00%'

        foreach ($tipo in @('Detección', 'FPR')) {
            $col1 = if ($tipo -eq 'Detección') { 2 } else { 4 }
            $col2 = $col1 + 1
            $left = if ($tipo -eq 'Detección') { 390 } else { 835 }
            $top = $resumen.Cells.Item($inicio, 1).Top
            $objeto = $resumen.ChartObjects().Add($left, $top, 420, 270)
            $grafico = $objeto.Chart
            $grafico.ChartType = 51 # columnas agrupadas
            $grafico.HasTitle = $true
            $grafico.ChartTitle.Text = "$tipo · $($nivel.Umbral)"
            if ($tipo -eq 'Detección') {
                $grafico.Axes(2).MinimumScale = 0
                $grafico.Axes(2).MaximumScale = 1
            }
            foreach ($col in @($col1, $col2)) {
                $serie = $grafico.SeriesCollection().NewSeries()
                $serie.Name = if (($col % 2) -eq 0) { 'Snort' } else { 'Suricata' }
                $serie.XValues = $resumen.Range("A${primera}:A${ultima}")
                $serie.Values = $resumen.Range($resumen.Cells.Item($primera, $col), $resumen.Cells.Item($ultima, $col))
            }
            $grafico.HasLegend = $true
        }
        $inicio += 22
    }

    $resumen.Activate()
    $resumen.Range('A1').Select()
    $libro.SaveAs($Salida, 51)
    Write-Output "HOJAS=$($libro.Worksheets.Count) RESUMEN=Resumen IDS GRAFICOS=8"
}
finally {
    if ($libro) { $libro.Close($false) }
    if ($excel) { $excel.Quit() }
}
