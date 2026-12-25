# Requires RouterOS 7.22 or later for IPv6 shift operators.
# Install as the named script cloudflare-sync and run it by name.
# A missing scheduler is created for 03:00 router time each day.

:if ([:jobname] != "cloudflare-sync") do={
    :log error "cloudflare-sync: run the named script cloudflare-sync"
    :error "cloudflare-sync must run as the named script cloudflare-sync"
}
:if ([/system script job print count-only as-value where script="cloudflare-sync"] > 1) do={
    :log warning "cloudflare-sync: another instance is already running"
    :error "cloudflare-sync is already running"
}

:if ([:len [/system scheduler find where name="cloudflare-sync"]] = 0) do={
    :local scriptPolicy [/system script get [find where name="cloudflare-sync"] policy]
    /system scheduler add name="cloudflare-sync" start-time=03:00:00 interval=1d on-event="/system script run cloudflare-sync" policy=$scriptPolicy
    :log info "cloudflare-sync: installed daily scheduler for 03:00"
}

:local listName "cloudflare-ips"
:local tag "cf-auto"

:local cidrKey do={
    :local value [:tostr $1]
    :local fam $2
    :local address $value
    :local prefix 32
    :if ($fam = "v6") do={ :set prefix 128 }
    :local slash [:find $value "/"]
    :if ([:typeof $slash] != "nil") do={
        :set address [:pick $value 0 $slash]
        :local prefixText [:pick $value ($slash + 1) [:len $value]]
        :if (!($prefixText ~ "^[0-9]+\$")) do={ :return $value }
        :set prefix [:tonum $prefixText]
        :if ([:typeof $prefix] != "num") do={ :return $value }
    }

    :if ($fam = "v4") do={
        :local parsed [:toip $address]
        :if (([:typeof $parsed] != "ip") or ($prefix < 8) or ($prefix > 32)) do={ :return $value }
        :local network ($parsed & (255.255.255.255 << (32 - $prefix)))
        :if ($prefix = 32) do={ :return [:tostr $network] }
        :return ([:tostr $network] . "/" . $prefix)
    } else={
        :local parsed [:toip6 $address]
        :if (([:typeof $parsed] != "ip6") or ($prefix < 8) or ($prefix > 128)) do={ :return $value }
        :local network ($parsed & (ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff << (128 - $prefix)))
        :if ($prefix = 128) do={ :return [:tostr $network] }
        :return ([:tostr $network] . "/" . $prefix)
    }
}

:local getEntry do={
    :local entry [:toarray ""]
    :onerror err in={
        :if ($2 = "v4") do={
            :set entry [/ip firewall address-list get $1]
        } else={
            :set entry [/ipv6 firewall address-list get $1]
        }
    } do={
        :if ([:pick $err 0 12] != "no such item") do={ :error $err }
    }
    :return $entry
}

:local sameEntry do={
    :local entry $1
    :if ([:typeof ($entry->"address")] = "nothing") do={ :return false }
    :if (($entry->"list") != $4) do={ :return false }
    :local key $5
    :return ([$key ($entry->"address") $2] = $3)
}

:local enableEntry do={
    :local enabled true
    :onerror err in={
        :if ($2 = "v4") do={
            /ip firewall address-list enable $1
        } else={
            /ipv6 firewall address-list enable $1
        }
    } do={
        :if ([:pick $err 0 12] != "no such item") do={ :error $err }
        :set enabled false
    }
    :return $enabled
}

:local removeEntry do={
    :local removed true
    :onerror err in={
        :if ($2 = "v4") do={
            /ip firewall address-list remove $1
        } else={
            /ipv6 firewall address-list remove $1
        }
    } do={
        :if ([:pick $err 0 12] != "no such item") do={ :error $err }
        :set removed false
    }
    :return $removed
}

:local v4 [:toarray ""]
:local v6 [:toarray ""]
:local currentFamily ""
:local validated true

:do {
    :foreach fam in={"v4";"v6"} do={
        :set currentFamily $fam
        :local url "https://www.cloudflare.com/ips-v4"
        :local rx "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+/[0-9]+\$"
        :if ($fam = "v6") do={
            :set url "https://www.cloudflare.com/ips-v6"
            :set rx "^[0-9a-fA-F]*:[0-9a-fA-F:]*/[0-9]+\$"
        }

        # ----- download and validate -----
        :local resp [/tool fetch url=$url check-certificate=yes output=user as-value]
        :if (($resp->"status") != "finished") do={ :error "fetch failed" }
        :log info "cloudflare-sync: downloaded $fam address list"

        :local data (($resp->"data") . "\n")
        :local new [:toarray ""]
        :local total 0

        :while ([:len $data] > 0) do={
            :local eol [:find $data "\n"]
            :local line [:pick $data 0 $eol]
            :set data [:pick $data ($eol + 1) [:len $data]]

            :if ([:pick $line ([:len $line] - 1) [:len $line]] = "\r") do={
                :set line [:pick $line 0 ([:len $line] - 1)]
            }

            :if ([:len $line] > 0) do={
                :if (!($line ~ $rx)) do={ :error "bad line: $line" }
                :local slash [:find $line "/"]
                :local address [:pick $line 0 $slash]
                :local prefix [:tonum [:pick $line ($slash + 1) [:len $line]]]
                :if ([:typeof $prefix] != "num") do={ :error "bad prefix: $line" }
                :if ($prefix < 8) do={ :error "prefix too wide: $line" }
                :if ($fam = "v4") do={
                    :if ($prefix > 32) do={ :error "prefix too wide: $line" }
                    :local parsed [:toip $address]
                    :if ([:typeof $parsed] != "ip") do={ :error "bad IPv4 address: $line" }
                } else={
                    :if ($prefix > 128) do={ :error "prefix too wide: $line" }
                    :local compression [:find $address "::"]
                    :if ([:typeof $compression] != "nil") do={
                        :local nextCompression [:find $address "::" ($compression + 2)]
                        :if ([:typeof $nextCompression] != "nil") do={ :error "multiple IPv6 compressions: $line" }
                    }
                    :local parsed [:toip6 $address]
                    :if ([:typeof $parsed] != "ip6") do={ :error "bad IPv6 address: $line" }
                }
                :local cidr [$cidrKey $line $fam]
                :if ([:typeof ($new->$cidr)] = "nothing") do={
                    :set ($new->$cidr) true
                    :set total ($total + 1)
                }
            }
        }

        :if ($total < 5) do={ :error "only $total entries, refusing" }
        :if ($fam = "v4") do={ :set v4 $new } else={ :set v6 $new }
    }
} on-error={
    :set validated false
    :log error "cloudflare-sync: $currentFamily download or validation failed; no changes made"
}

:if ($validated) do={
    :foreach fam in={"v4";"v6"} do={
        :onerror err in={
            :local new $v4
            :if ($fam = "v6") do={ :set new $v6 }

            # ----- read current entries -----
            :local known [:toarray ""]
            :local ids [:toarray ""]
            :if ($fam = "v4") do={
                :set ids [/ip firewall address-list find where list=$listName]
            } else={
                :set ids [/ipv6 firewall address-list find where list=$listName]
            }
            :foreach i in=$ids do={
                :local entry [$getEntry $i $fam]
                :if ([:typeof ($entry->"address")] != "nothing") do={
                    :local cidr [$cidrKey ($entry->"address") $fam]
                    :set ($known->$cidr) $i
                }
            }

            :foreach cidr,v in=$new do={
                :if ([:typeof ($known->$cidr)] != "nothing") do={
                    :local entry [$getEntry ($known->$cidr) $fam]
                    :if ([$sameEntry $entry $fam $cidr $listName $cidrKey]) do={
                        :if ((($entry->"comment") != $tag) and (($entry->"disabled") or ($entry->"dynamic"))) do={
                            :error "untagged entry conflicts with $cidr"
                        }
                    }
                }
            }

            # ----- add missing -----
            :local added 0
            :foreach cidr,v in=$new do={
                :local present false
                :local restore [:toarray ""]
                :if ([:typeof ($known->$cidr)] != "nothing") do={
                    :local entry [$getEntry ($known->$cidr) $fam]
                    :if ([$sameEntry $entry $fam $cidr $listName $cidrKey]) do={
                        :if ($entry->"dynamic") do={
                            :if (($entry->"comment") != $tag) do={ :error "untagged entry conflicts with $cidr" }
                            :if ([$removeEntry ($known->$cidr) $fam]) do={ :set restore $entry }
                        } else={
                            :if ($entry->"disabled") do={
                                :if (($entry->"comment") != $tag) do={ :error "untagged entry conflicts with $cidr" }
                                :set present [$enableEntry ($known->$cidr) $fam]
                            } else={
                                :set present true
                            }
                        }
                    }
                }
                :if (!$present) do={
                    :onerror addErr in={
                        :if ($fam = "v4") do={
                            /ip firewall address-list add list=$listName address=$cidr comment=$tag
                        } else={
                            /ipv6 firewall address-list add list=$listName address=$cidr comment=$tag
                        }
                    } do={
                        :if ([:typeof ($restore->"address")] != "nothing") do={
                            :onerror restoreErr in={
                                :if ($fam = "v4") do={
                                    :if ([:typeof ($restore->"timeout")] = "time") do={
                                        /ip firewall address-list add list=($restore->"list") address=($restore->"address") comment=($restore->"comment") disabled=($restore->"disabled") timeout=($restore->"timeout")
                                    } else={
                                        /ip firewall address-list add list=($restore->"list") address=($restore->"address") comment=($restore->"comment") disabled=($restore->"disabled") dynamic=yes
                                    }
                                } else={
                                    :if ([:typeof ($restore->"timeout")] = "time") do={
                                        /ipv6 firewall address-list add list=($restore->"list") address=($restore->"address") comment=($restore->"comment") disabled=($restore->"disabled") timeout=($restore->"timeout")
                                    } else={
                                        /ipv6 firewall address-list add list=($restore->"list") address=($restore->"address") comment=($restore->"comment") disabled=($restore->"disabled") dynamic=yes
                                    }
                                }
                            } do={
                                :log error "cloudflare-sync: $fam failed to restore $cidr: $restoreErr"
                            }
                        }
                        :error "failed to add $cidr: $addErr"
                    }
                    :set added ($added + 1)
                }
            }

            # ----- remove stale -----
            :local removed 0
            :if ($fam = "v4") do={
                :set ids [/ip firewall address-list find where list=$listName comment=$tag]
            } else={
                :set ids [/ipv6 firewall address-list find where list=$listName comment=$tag]
            }
            :foreach i in=$ids do={
                :local entry [$getEntry $i $fam]
                :if ([:typeof ($entry->"address")] != "nothing") do={
                    :local cidr [$cidrKey ($entry->"address") $fam]
                    :if ((($entry->"list") = $listName) and (($entry->"comment") = $tag) and ([:typeof ($new->$cidr)] = "nothing")) do={
                        :set entry [$getEntry $i $fam]
                        :if (([$sameEntry $entry $fam $cidr $listName $cidrKey]) and (($entry->"comment") = $tag)) do={
                            :if ([$removeEntry $i $fam]) do={ :set removed ($removed + 1) }
                        }
                    }
                }
            }

            :if (($added + $removed) > 0) do={ :log info "cloudflare-sync: $fam +$added -$removed" }
        } do={ :log error "cloudflare-sync: $fam sync failed: $err" }
    }
}
