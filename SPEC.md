# dns-bypass-check — especificación de la v0.1

Nombre provisional. Herramienta de línea de comandos que se ejecuta en un equipo
de la red local (normalmente el mismo donde corre Pi-hole) y responde a una
pregunta: **¿pueden los dispositivos de esta red resolver nombres sin pasar por
Pi-hole?** Para cada camino abierto dice cómo cerrarlo.

## Principios

- **Solo lectura.** No cambia nada en la red, en el router ni en Pi-hole.
- **Un binario sin dependencias** para linux/amd64, arm64 y armv7 (Raspberry Pi).
- **Inofensiva para la red.** Pocos paquetes, sin barridos de puertos ni escaneo
  de dispositivos.
- **Cada fallo trae su arreglo**, explicado para alguien que no es de redes.
- Salida legible por defecto y `--json` para automatizar. Código de salida
  distinto de 0 si hay algún camino abierto.

## Entrada

- `--pihole <ip>[,<ip6>...]`: direcciones de Pi-hole. Si no se da, se usan las de
  la propia máquina.
- `--api <url>` y `--password <app password>` (opcionales): habilitan el chequeo 7.
- `--iface <nombre>`: interfaz por la que hacer los chequeos de IPv6 y DHCP.

## Chequeos de la v0.1

| # | Chequeo | Cómo | Falla si | Privilegios |
|---|---|---|---|---|
| 1 | DNS anunciado por IPv6 (RA/RDNSS) | Envía un Router Solicitation y recoge los Router Advertisement durante unos segundos; lee la opción RDNSS y los flags M/O | Algún RDNSS no es una dirección de Pi-hole | CAP_NET_RAW |
| 2 | DNS por DHCPv6 | Si el RA lleva M u O: Information-Request y opción 23 | Algún servidor DNS no es Pi-hole | CAP_NET_RAW |
| 3 | DNS por DHCPv4 | DHCPDISCOVER sin pedir dirección; lee la opción 6 de cada OFFER (detecta también un segundo servidor DHCP) | Algún DNS no es Pi-hole | CAP_NET_RAW |
| 4 | Salida a DNS externos (puerto 53) | Consulta un nombre de prueba a 1.1.1.1, 8.8.8.8 y 9.9.9.9 (y sus IPv6) por UDP y TCP | Alguno responde: un dispositivo con DNS fijo se salta Pi-hole | No |
| 5 | DNS cifrado DoT (puerto 853) | Handshake TLS con 1.1.1.1:853 y dns.google:853 | El handshake completa | No |
| 6 | DNS cifrado DoH y dominios "canario" | Pide a Pi-hole `use-application-dns.net` (canario de Firefox), `mask.icloud.com` y `mask-h2.icloud.com` (iCloud Private Relay) | Pi-hole los resuelve con normalidad: Firefox y los dispositivos Apple pueden activar su DNS propio | No |
| 7 | Pi-hole ve las consultas (opcional) | Consulta un nombre único a través de Pi-hole y comprueba con la API v6 que aparece en el registro | No aparece | No |

Resultado de cada chequeo: `OK`, `ABIERTO` (camino de bypass), `AVISO` o `NO
COMPROBADO` (falta de privilegios o no aplica, por ejemplo una red sin IPv6).

## Fuera de la v0.1

- Revisar dispositivo por dispositivo (la herramienta mira la red, no cada cliente).
- Bloquear o redirigir nada; como mucho, explicar cómo hacerlo.
- AdGuard Home y otros filtros (posible v0.2: los chequeos 1-6 no dependen de Pi-hole).
- Windows y macOS.
- Configurar routers automáticamente.

## Ejemplo de salida

```
dns-bypass-check 0.1.0 — Pi-hole: 192.168.1.145, fd00::145

[ABIERTO] 1 DNS anunciado por IPv6
         El router (fe80::1) anuncia como DNS 2a01:xxxx::1, que no es Pi-hole.
         Los móviles Android usan ese DNS y se saltan Pi-hole.
         Arreglo: en el router, desactiva el anuncio de DNS por RA o pon la
         dirección IPv6 de Pi-hole. (Guía: ZTE, Fritz!Box, OpenWrt...)
[OK]      3 DNS por DHCPv4: todos los servidores reparten 192.168.1.145
[ABIERTO] 4 Salida a DNS externos: 8.8.8.8 responde por UDP/53
         ...
Resumen: 2 caminos abiertos, 4 OK, 1 no comprobado.
```

## Implementación

- Go, con `github.com/miekg/dns` (DNS), `golang.org/x/net/icmp` + `ipv6` (RA) y
  `github.com/insomniacslk/dhcp` (DHCPv4/DHCPv6).
- Banco de pruebas: la red de casa, que ya tiene el caso real del chequeo 1
  (router ZTE con IPv6 de Digi; ver la nota del Pi-hole secundario), y una red
  aislada en el Proxmox con un `radvd` que anuncie un DNS ajeno.
- Primer chequeo a implementar: el 1.
