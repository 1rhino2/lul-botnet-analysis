rule Linux_Carrier_Lul_DDoS_Bot_20260827
{
    meta:
        author = "Bobbeh Rhino"
        date = "2026-08-27"
        description = "Detects the fresh multi-architecture lul/carrier Linux DDoS bot build set"
        source = "Cowrie capture and static reverse engineering"

    strings:
        $proc_unix = "/proc/net/unix" ascii
        $rp_filter = "/proc/sys/net/ipv4/conf/all/rp_filter" ascii

        $game_1 = "TSource Engine" ascii
        $game_2 = "fortnite" fullword ascii
        $game_3 = "rainbow" fullword ascii
        $game_4 = "discord" fullword ascii
        $game_5 = "raknet" fullword ascii
        $game_6 = "handshake" fullword ascii

        $ssh_1 = "SSH-2.0-OpenSSH_9.6\r\n" ascii
        $ssh_2 = "SSH-2.0-OpenSSH_8.9\r\n" ascii
        $ssh_3 = "SSH-2.0-OpenSSH_7.4\r\n" ascii
        $ssh_4 = "SSH-2.0-libssh_0.10.6\r\n" ascii
        $ssh_5 = "SSH-2.0-PuTTY_Release_0.81\r\n" ascii

    condition:
        uint32(0) == 0x464c457f and
        filesize < 300KB and
        $proc_unix and $rp_filter and
        3 of ($game_*) and
        3 of ($ssh_*)
}
