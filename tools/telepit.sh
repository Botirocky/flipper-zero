#!/bin/sh
FW=${FW:-$HOME/Momentum-Firmware}
ITT=$(cd "$(dirname "$0")" && pwd)
CEL="$ITT/../own app"
PORT=$(ls /dev/serial/by-id/usb-Flipper_Devices_Inc.* 2>/dev/null | head -1)
APPOK="egbolt:Tools:TOOLS orarend:Tools:TOOLS alhalo:Tools:TOOLS szokartya:Tools:TOOLS bitjatek:Games:GAMES leszallo:Games:GAMES kabelrendezo:Games:GAMES reflex:Games:GAMES barlang:Games:GAMES jelvadasz:Sub-GHz:SUB-GHZ alvasidozito:Infrared:INFRA"
hiba=0
for sor in $APPOK; do
    app=${sor%%:*}
    maradek=${sor#*:}
    kat=${maradek%%:*}
    mappa=${maradek#*:}
    if [ $# -gt 0 ]; then
        case " $* " in *" $app "*) ;; *) continue ;; esac
    fi
    printf '%-14s ' "$app"
    if ! (cd "$FW" && ./fbt "fap_$app" >/tmp/telepit-$app.log 2>&1); then
        echo "FORDITASI HIBA (/tmp/telepit-$app.log)"
        hiba=1
        continue
    fi
    fap="$FW/build/f7-firmware-C/.extapps/$app.fap"
    mkdir -p "$CEL/$mappa/$app"
    rsync -a --delete --exclude '__pycache__' "$FW/applications_user/$app/" "$CEL/$mappa/$app/"
    cp "$fap" "$CEL/$mappa/$app/$app.fap"
    if [ -n "$PORT" ]; then
        (cd "$FW" && uv run -q --with pyserial --with colorlog python3 scripts/storage.py -p "$PORT" send "$fap" "/ext/apps/$kat/$app.fap" >/dev/null 2>&1) && echo "kesz, feltoltve: /ext/apps/$kat/$app.fap" || { echo "kesz, de a feltoltes nem sikerult"; hiba=1; }
    else
        echo "kesz (nincs Flipper csatlakoztatva, csak forditas)"
    fi
done
exit $hiba
