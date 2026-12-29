# Análisis de rendimiento de NGFW/IDS/IPS en MITRE ATT&CK Mobile

Continuando con la línea de investigación del departamento de Ingeniería Telemática de la Universidad de Sevilla, este Trabajo Fin de Grado estudia las capacidades de detección de Snort, FortiGate y Palo Alto en el entorno móvil (Android/iOS). El marco de referencia utilizado es **MITRE ATT&CK Mobile, versión 18**.

El objetivo principal es comparar Snort como IDS abierto con los NGFW de Fortinet y Palo Alto, utilizando tráfico malicioso y benigno para evaluar detecciones y falsos positivos. Suricata se incorporó inicialmente por las reglas Echap; como ese conjunto no aportó alertas en la corrida revisada y las diferencias entre motores y firmas complican la comparación principal, **queda fuera del alcance final por decisión del autor**. Sus resultados y ejecutor se conservan como material exploratorio para una posible ampliación justificada por otro ruleset.

## Procedimiento

El estudio se puede descomponer en las siguientes fases:

1. Seleccionar las técnicas de MITRE ATT&CK Mobile observables en red y las familias de malware que permitan estudiarlas.
2. Analizar el código de las muestras y las referencias técnicas para identificar los protocolos, mensajes y secuencias de comunicación asociados a cada técnica.
3. Obtener capturas de tráfico (PCAPs) de datasets o generarlas en laboratorios controlados, ejecutando muestras en Android Emulator o reproduciendo sus comunicaciones mediante clientes y servidores Python. Recopilar también tráfico benigno de aplicaciones legítimas.
4. Comprobar en Wireshark que las capturas contienen los comportamientos descritos, utilizando las claves o secretos de sesión del laboratorio cuando sea necesario.
5. Suministrar las capturas a Snort con los conjuntos de reglas seleccionados y a FortiGate y Palo Alto cuando estén disponibles. Analizar los logs generados tanto con tráfico malicioso como con tráfico benigno.
6. Crear tablas de detecciones que relacionen las alertas con las técnicas estudiadas y comparar la cobertura, los falsos positivos y las limitaciones de cada sistema.

## Contenido del repositorio

- [06-docs/Markdowns](06-docs/Markdowns/): objetivos, marco teórico y análisis de las muestras.
- [06-docs/Memoria-Quarto](06-docs/Memoria-Quarto/): fuentes de la memoria del TFG.
- [01-traffic](01-traffic/): PCAP finales en `attacks/pcaps/new/`, capturas anteriores en `attacks/pcaps/old/` y procedencia del benigno externo en `clear/`.
- [02-analysis](02-analysis/): logs RS por detector y tipo de tráfico, recuentos CSV, metadatos de la corrida y pruebas de validación.
- [03-snort](03-snort/) y [04-suricata](04-suricata/): configuraciones y reglas de cada motor.
- [05-scripts](05-scripts/): ejecución, validación y análisis de resultados IDS.
- [Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx](<Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx>): libro principal de resultados.
- [07-mitre](07-mitre/): datos de MITRE ATT&CK Mobile utilizados como referencia.

Los PCAP benignos externos no se versionan por su tamaño. Su procedencia se conserva en [01-traffic/clear/Fuente.md](01-traffic/clear/Fuente.md). Los objetos grandes publicados se descargan con `git lfs pull`. El código de los laboratorios de generación y las copias de trabajo no forman parte del árbol publicable.

El [mapa de los 33 PCAPNG finales](01-traffic/attacks/mapa_nombres_pcapng.csv) documenta el nombre anterior y actual, tamaño y SHA-256 de cada captura de ataque. Las versiones anteriores se conservan en `01-traffic/attacks/pcaps/old/`; el inventario de la próxima ejecución apunta a `new/`.

El libro y los CSV conservan la exploración Suricata ya realizada. **Sus columnas no forman parte de la comparación final vigente**; antes de entregar tablas definitivas se ajustará su presentación sin borrar la evidencia histórica. La decisión y su alcance constan en [el seguimiento](06-docs/SEGUIMIENTO_HALLAZGOS_TUTOR.md).
