param(
    [Parameter(Mandatory = $true)][string]$Entrada,
    [Parameter(Mandatory = $true)][string]$Salida
)

$ErrorActionPreference = 'Stop'
$excel = $null
$libro = $null

function Mover-Bloque {
    param($Libro, [string]$Origen, [string]$Destino,
          [string]$ColumnasNuevas, [string]$RangoOrigen, [string]$CeldaDestino)
    $src = $null
    $dst = $null
    for ($intento = 0; $intento -lt 6; $intento++) {
        try {
            $src = $Libro.Worksheets.Item($Origen)
            $dst = $Libro.Worksheets.Item($Destino)
            if ($null -ne $src -and $null -ne $dst) { break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if ($null -eq $src -or $null -eq $dst) { throw "Excel no devolvió las hojas $Origen y $Destino" }
    $dst.Columns($ColumnasNuevas).Insert() | Out-Null
    $src.Range($RangoOrigen).Cut($dst.Range($CeldaDestino)) | Out-Null
    Write-Output "MOVIDO $Origen -> $Destino $CeldaDestino"
}

try {
    $ruta = (Resolve-Path -LiteralPath $Entrada).Path
    $hash = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash
    if ($hash -ne '278AED6068E01CE5ACC7AC89054890EF375F46ADA53E1DD33A3EE860070EE153') {
        throw "El libro fuente ha cambiado ($hash); revisar antes de integrar."
    }
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $excel.ScreenUpdating = $false
    $libro = $excel.Workbooks.Open($ruta, 0, $false)
    Start-Sleep -Seconds 5

    # Mover celdas mediante Excel actualiza las referencias entrantes de modo
    # nativo. Se avanza desde las entradas hasta las tablas derivadas.
    Mover-Bloque $libro '(A) Ataques Suricata' '(A) Ataques' 'JS:SI' 'BB1:JR250' 'JS1'
    Mover-Bloque $libro '(B) Legitimo Suricata' '(B) Legitimo' 'JQ:TZ' 'G1:JP8' 'JQ1'
    Mover-Bloque $libro 'Tabla 2 - Suricata' 'Tabla 2 - Ataques detec (Imple)' 'AY:CQ' 'F1:AX189' 'AY1'
    # Las filas 3, 15, 27 y 39 tienen un denominador combinado B:N.
    # Es compartido por los motores, por lo que se conserva en B y no se
    # intenta cortar una parte de esas celdas combinadas.
    $src3 = $libro.Worksheets.Item('Tabla 3 - Suricata')
    $dst3 = $libro.Worksheets.Item('Tabla 3 (Legítimo)')
    $dst3.Columns('K:S').Insert() | Out-Null
    foreach ($segmento in @(@('B1:J2','K1'),@('B4:J14','K4'),
                            @('B16:J26','K16'),@('B28:J38','K28'),
                            @('B40:J47','K40'))) {
        $src3.Range($segmento[0]).Cut($dst3.Range($segmento[1])) | Out-Null
    }
    Write-Output 'MOVIDO Tabla 3 - Suricata -> Tabla 3 (Legítimo) K:S'

    $niveles = @(
        @{ T2='T2 (At) S<=4, FG>=1'; T4='T4 (Rend) S<=4, FG>=1'; T5='T5 (Pru) S<=4,FG>=1'; S2='Suricata T2 P4 FG1'; S4='Suricata T4 P4 FG1'; S5='Suricata T5 P4 FG1' },
        @{ T2='T2 (At) S<=3, FG>=2'; T4='T4 (Rend) S<=3, FG>=2'; T5='T5 (Pru) S<=3,FG>=2'; S2='Suricata T2 P3 FG2'; S4='Suricata T4 P3 FG2'; S5='Suricata T5 P3 FG2' },
        @{ T2='T2 (At) S<=2, FG>=3'; T4='T4 (Rend) S<=2, FG>=3'; T5='T5 (Pru) S<=2,FG>=3'; S2='Suricata T2 P2 FG3'; S4='Suricata T4 P2 FG3'; S5='Suricata T5 P2 FG3' },
        @{ T2='T2 (At) S<=1, FG>=4'; T4='T4 (Rend) S<=1, FG>=4'; T5='T5 (Pru) S<=1,FG>=4'; S2='Suricata T2 P1 FG4'; S4='Suricata T4 P1 FG4'; S5='Suricata T5 P1 FG4' }
    )
    foreach ($n in $niveles) {
        Mover-Bloque $libro $n.S2 $n.T2 'BI:DJ' 'G1:BH1035' 'BI1'
        $src4 = $libro.Worksheets.Item($n.S4)
        $dst4 = $libro.Worksheets.Item($n.T4)
        $dst4.Columns('K:S').Insert() | Out-Null
        foreach ($segmento in @(@('B1:J2','K1'),@('B6:J26','K6'))) {
            $src4.Range($segmento[0]).Cut($dst4.Range($segmento[1])) | Out-Null
        }
        Write-Output "MOVIDO $($n.S4) -> $($n.T4) K:S"

        $src5 = $libro.Worksheets.Item($n.S5)
        $dst5 = $libro.Worksheets.Item($n.T5)
        $dst5.Columns('K:S').Insert() | Out-Null
        foreach ($segmento in @(@('B1:J3','K1'),@('B5:J13','K5'),
                                @('B15:J41','K15'),@('B43:J61','K43'))) {
            $src5.Range($segmento[0]).Cut($dst5.Range($segmento[1])) | Out-Null
        }
        Write-Output "MOVIDO $($n.S5) -> $($n.T5) K:S"
    }

    # Las referencias a las áreas movidas ya fueron actualizadas por Cut.
    # Quedan algunas referencias a columnas compartidas A:F, que no se
    # movieron porque las hojas originales ya contienen esos datos.
    $nombres = [ordered]@{
        '(A) Ataques Suricata' = '(A) Ataques'
        '(B) Legitimo Suricata' = '(B) Legitimo'
        'Tabla 2 - Suricata' = 'Tabla 2 - Ataques detec (Imple)'
        'Tabla 3 - Suricata' = 'Tabla 3 (Legítimo)'
    }
    foreach ($n in $niveles) {
        $nombres[$n.S2] = $n.T2
        $nombres[$n.S4] = $n.T4
        $nombres[$n.S5] = $n.T5
    }
    $zonas = @(
        @('Tabla 2 - Ataques detec (Imple)','AY1:CQ189'),
        @('Tabla 3 (Legítimo)','K1:S47'),
        @('Resumen IDS','A1:V81')
    )
    foreach ($n in $niveles) {
        $zonas += ,@($n.T2,'BI1:DJ1035')
        $zonas += ,@($n.T4,'K1:S44')
        $zonas += ,@($n.T5,'K1:S198')
    }
    foreach ($zona in $zonas) {
        $area = $libro.Worksheets.Item($zona[0]).Range($zona[1])
        foreach ($viejo in $nombres.Keys) {
            $area.Replace($viejo, $nombres[$viejo], 2, 1, $false) | Out-Null
        }
    }
    Write-Output 'REFERENCIAS_COMPARTIDAS_REASIGNADAS'

    # Las tablas crudas no tenían un encabezado de motor en cada RS.
    foreach ($par in @(@('(A) Ataques',54,279,5),@('(B) Legitimo',7,277,6))) {
        $hoja = $libro.Worksheets.Item($par[0])
        for ($grupo = 0; $grupo -lt 45; $grupo++) {
            $s = $hoja.Cells.Item(1, [int]$par[1] + $grupo * [int]$par[3])
            $u = $hoja.Cells.Item(1, [int]$par[2] + $grupo * [int]$par[3])
            if ($s.Value2 -is [string] -and $s.Value2 -match '^RS[1-9]') { $s.Value2 = 'Snort ' + $s.Value2 }
            if ($u.Value2 -is [string] -and $u.Value2 -match '^RS[1-9]') { $u.Value2 = 'Suricata ' + $u.Value2 }
        }
    }

    $libro.SaveAs($Salida, 51)
    Write-Output "ETAPA_FUSION=$($libro.Worksheets.Count) hojas"
}
finally {
    if ($libro) { $libro.Close($false) }
    if ($excel) { $excel.Quit() }
}
