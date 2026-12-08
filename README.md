# TFG: Automatización de auditorías de seguridad en Linux

Herramienta en Python que audita y refuerza (*hardening*) servidores Linux:
descubre los servicios en escucha, evalúa un catálogo de reglas basado en
CIS Benchmarks y NIST SP 800-123, calcula una métrica de superficie de ataque
y aplica una remediación reversible.

Desarrollada como Trabajo de Fin de Grado en Ingeniería de Tecnologías de la
Telecomunicación (EITE, Universidad de Las Palmas de Gran Canaria).

## Qué hace

- Descubre los puertos en escucha de la propia máquina con `ss`.
- Evalúa 43 reglas en siete categorías (servicios, red, SSH, cuentas, permisos,
  registro y actualizaciones), definidas en YAML.
- Calcula la superficie de ataque S antes y después de remediar.
- Remedia las desviaciones y permite revertirlas (`rollback`).

## Contenido del repositorio

    tfg-auditoria-seguridad/
      auditor/    Paquete Python con la lógica de la herramienta
      catalog/    Catálogo de reglas en YAML y pesos de severidad
      lab/        Aprovisionamiento del escenario vulnerable de pruebas
      analisis/   Script para comparar los informes generados durante la auditoría

## Inicio rápido

    cd tfg-auditoria-seguridad
    sudo apt install python3-yaml
    sudo python3 -m auditor audit

La documentación completa (requisitos, modos de uso, métrica y laboratorio)
está en [tfg-auditoria-seguridad/README.md](tfg-auditoria-seguridad/README.md).

## Resultados

(Aquí, 2-3 líneas con tu resultado principal: S antes y después de remediar
en el laboratorio. Pon solo cifras que hayas medido tú.)

## Aviso

El script del laboratorio crea un sistema deliberadamente inseguro. Ejecútalo
solo en una máquina virtual desechable, nunca en producción.

## Autor

Carlos Álvarez Tovar · [LinkedIn](https://www.linkedin.com/in/...)

## Licencia

(Elige una, por ejemplo MIT, y añade el fichero LICENSE.)
