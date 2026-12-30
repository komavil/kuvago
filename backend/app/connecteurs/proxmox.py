# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Proxmox VE (type `proxmox`) : inventaire d'un cluster ou d'un nœud seul par l'API REST /api2/json, en
lecture seule (GET seulement, hors ouverture de session par ticket).

Copie figée : authentification (jeton d'API ou ticket), lecture `_get` et petites fonctions de décodage viennent du
connecteur Proxmox de konfora (commit ac90145, même auteur, même licence) ; les écritures (corrections) n'ont pas été
reprises. Le métier est propre à kartovia.

Sources consultées le 2026-12-28 : schéma officiel de l'API https://pve.proxmox.com/pve-docs/api-viewer/ (PVE 9.x) —
GET /version ; GET /cluster/status [{type cluster|node, name, nodes, quorate}] ; GET /cluster/resources [{id, type
node|qemu|lxc|storage|sdn, node, vmid, name, status, maxmem, maxcpu, maxdisk, disk, storage, plugintype, shared,
template}] ; GET /nodes/{n}/status {cpuinfo {model, cpus, sockets}, memory {total}, pveversion, current-kernel
{sysname, release} (kversion avant PVE 9)} ; un nœud hors ligne répond 595 à tout appel relayé : ses invités sont
relevés depuis /cluster/resources, sans configuration ;
GET /nodes/{n}/network [{iface, type eth|bridge|bond|vlan|OVSBridge…, active, address, cidr, bridge_ports, slaves,
vlan-id, vlan-raw-device, bridge_vlan_aware}] ; GET /nodes/{n}/qemu/{vmid}/config (netN « modèle=MAC,bridge=…,tag=…,
trunks=… », scsiN / virtioN / sataN / ideN « stockage:volume,size=… », name, cores, sockets, memory, smbios1
« uuid=… ») ; GET /nodes/{n}/lxc/{vmid}/config (netN « name=eth0,bridge=…,hwaddr=…,ip=…,tag=… », rootfs, mpN) ;
GET /cluster/sdn/vnets [{vnet, zone, tag, alias}] ; GET /nodes/{n}/hardware/... non lu. Détail :
docs/etude/plateformes-inventaire.md.
Droits minimaux : rôle intégré PVEAuditor sur « / » avec propagation (jeton à privilèges séparés : même ACL sur le
jeton). Options de cible : `vm_max` (0 à 20000, 5000 par défaut).
Secret : {jeton_id: "USER@REALM!TOKENID", jeton: "SECRET"} (recommandé), {jeton: "USER@REALM!TOKENID=SECRET"},
ou {utilisateur: "USER@REALM", mot_de_passe} (ticket)."""
from __future__ import annotations

import re
from urllib.parse import quote

from . import Connecteur, Objet, Releve, enregistrer, normaliser_mac
from ._commun import Session, erreur, liste_bornee, nettoyer

T = "proxmox"
_NOEUD = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")
_IFACE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")
_DISQUE = re.compile(r"^(scsi|virtio|sata|ide|efidisk|tpmstate|rootfs|mp)\d{0,2}$")
VM_MAX_DEFAUT, VM_MAX_BORNE = 5000, 20000
RESSOURCES_MAX = 100_000                 # /cluster/resources : nœuds × stockages + invités + SDN (taille déjà bornée)
_JETON_ID = re.compile(r"^[^\s:!=@]{1,64}@[A-Za-z0-9][A-Za-z0-9._\-]{0,31}![A-Za-z][A-Za-z0-9._\-]{0,63}$")
_JETON_SECRET = re.compile(r"^[A-Za-z0-9\-]{8,128}$")
_USERID = re.compile(r"^[^\s:!=@/]{1,64}@[A-Za-z0-9][A-Za-z0-9._\-]{0,31}$")


def _bool(v):
    """0/1, « 0 »/« 1 », booléen → booléen ; autre chose → None (fait inconnu)."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and v in (0, 1):
        return bool(v)
    if isinstance(v, str) and v.strip() in ("0", "1"):
        return v.strip() == "1"
    return None



def _entier(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def _propriete(v, cle: str):
    """Chaîne de propriétés PVE (« type=secure,network=… ») ou objet déjà décodé → valeur de `cle`."""
    if isinstance(v, dict):
        return v.get(cle)
    if isinstance(v, str):
        for morceau in v.split(","):
            k, _, val = morceau.partition("=")
            if _ and k.strip() == cle:
                return val.strip()
        if "=" not in v and cle == "type":            # clé par défaut (default_key) écrite seule
            return v.strip()
    return None




@enregistrer
class ProxmoxVE(Connecteur):
    type = T
    libelle = "Proxmox VE"
    plateformes = ("proxmox",)
    port_defaut = 8006
    transport = "tls"

    # --- authentification et lecture (copie konfora) -----------------------------------------------------------
    def _jeton(self) -> tuple[str, str] | None:
        jid, sec = self.secret.get("jeton_id"), self.secret.get("jeton")
        if not sec:
            return None
        if not jid:
            if "=" not in sec:
                raise erreur(T, "auth_refusee", "jeton Proxmox VE mal formé (USER@REALM!ID et secret)")
            jid, sec = sec.rsplit("=", 1)
        if not _JETON_ID.match(jid) or not _JETON_SECRET.match(sec):
            raise erreur(T, "auth_refusee", "jeton Proxmox VE mal formé (USER@REALM!ID et secret)")
        return jid, sec

    def _ouvrir(self) -> Session:
        j = self._jeton()
        if j:
            s = Session(self, secrets=j)
            s.entetes["Authorization"] = f"PVEAPIToken={j[0]}={j[1]}"
            s.par_jeton, s.csrf, s.compte = True, "", j[0].split("!", 1)[0]
            return s
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants Proxmox VE manquants (jeton d'API conseillé)")
        s = Session(self, secrets=(u, p))
        s.par_jeton, s.compte = False, u
        try:
            r = s.requete("POST", "/api2/json/access/ticket", data={"username": u, "password": p})
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "Proxmox VE a refusé les identifiants")
            if r.code != 200:
                raise erreur(T, "reponse_invalide", f"ouverture de session : {r.refus()}")
            d = self._donnees(r, "ouverture de session")
            ticket = d.get("ticket") if isinstance(d, dict) else None
            csrf = d.get("CSRFPreventionToken") if isinstance(d, dict) else None
            if not isinstance(ticket, str) or not isinstance(csrf, str) or not ticket or not csrf \
                    or len(ticket) > 4096 or len(csrf) > 512 or any(c in ticket + csrf for c in "\r\n;"):
                raise erreur(T, "reponse_invalide", "ouverture de session : ticket absent ou invalide")
            s.secrets = (u, p, ticket, csrf)
            s.entetes["Cookie"] = f"PVEAuthCookie={ticket}"
            s.csrf = csrf
        except Exception:
            s.fermer()
            raise
        return s

    @staticmethod
    def _donnees(r, quoi: str):
        j = r.json(quoi)
        if not isinstance(j, dict) or "data" not in j:
            raise erreur(T, "reponse_invalide", f"{quoi} : enveloppe {{data}} attendue")
        return j["data"]

    def _get(self, s: Session, chemin: str, quoi: str, facultatif: bool = False, attendu=dict,
             maxi: int | None = None):
        """GET → données ; `facultatif` : droits insuffisants (403) ou chemin absent de cette version (404/501) →
        None (les faits correspondants restent inconnus). `maxi` : nombre d'éléments permis pour une liste
        (LIMITE_ELEMENTS de _commun par défaut)."""
        r = s.requete("GET", "/api2/json" + chemin)
        if r.code == 401:
            raise erreur(T, "auth_refusee", f"{quoi} : authentification refusée")
        if facultatif and r.code in (403, 404, 501):
            return None
        if r.code == 403:
            raise erreur(T, "auth_refusee", f"{quoi} : droits insuffisants (rôle PVEAuditor sur / nécessaire)")
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : {r.refus()}")
        d = self._donnees(r, quoi)
        if attendu is list:
            d = d if d is not None else []
            if maxi is not None and isinstance(d, list):
                if len(d) > maxi:
                    raise erreur(T, "reponse_invalide", f"{quoi} : plus de {maxi} éléments")
                return d
            return liste_bornee(T, d, quoi)
        if d is None:
            return {}
        if not isinstance(d, attendu):
            raise erreur(T, "reponse_invalide", f"{quoi} : {'objet' if attendu is dict else 'liste'} attendu")
        return d


    def _fermer(self, s: Session) -> None:
        s.fermer()                                   # jeton : rien à fermer ; ticket : expire seul (2 h)

    # --- inventaire ------------------------------------------------------------------------------------------
    def _vm_max(self) -> int:
        v = self.options.get("vm_max", VM_MAX_DEFAUT)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= VM_MAX_BORNE:
            raise erreur(T, "cible_invalide", f"option vm_max : entier de 0 à {VM_MAX_BORNE} attendu")
        return v

    def collecter(self) -> Releve:
        vm_max = self._vm_max()
        rel = Releve()
        s = self._ouvrir()
        try:
            version = self._get(s, "/version", "version", facultatif=True) or {}
            statut = self._get(s, "/cluster/status", "état du cluster", facultatif=True, attendu=list) or []
            ress = self._get(s, "/cluster/resources", "ressources du cluster", attendu=list,
                             maxi=RESSOURCES_MAX)
            vnets = self._get(s, "/cluster/sdn/vnets", "réseaux SDN", facultatif=True, attendu=list) or []
            noeuds = [r for r in ress if isinstance(r, dict) and r.get("type") == "node"
                      and isinstance(r.get("node"), str) and _NOEUD.match(r["node"])]
            details, en_ligne = {}, set()
            for n in noeuds:
                nom = n["node"]
                if n.get("status") != "online":
                    details[nom] = ({}, [])          # nœud hors ligne : tout appel relayé répond 595
                    continue
                en_ligne.add(nom)
                st = self._get(s, f"/nodes/{quote(nom)}/status", f"état du nœud {nom}", facultatif=True) or {}
                net = self._get(s, f"/nodes/{quote(nom)}/network", f"réseau du nœud {nom}", facultatif=True,
                                attendu=list) or []
                details[nom] = (st, net)
            invites = []
            for r in ress:
                if not isinstance(r, dict) or r.get("type") not in ("qemu", "lxc") \
                        or not isinstance(r.get("vmid"), int) or isinstance(r.get("vmid"), bool):
                    continue
                nd = r.get("node")
                if not isinstance(nd, str) or not _NOEUD.match(nd) or (noeuds and nd not in details):
                    continue
                if len(invites) >= vm_max:
                    rel.avertissements.append(f"plus de {vm_max} VM / conteneurs : les suivants ne sont pas relevés")
                    break
                cfg = {}                             # invité d'un nœud hors ligne : relevé sans sa configuration
                if not noeuds or nd in en_ligne:
                    cfg = self._get(s, f"/nodes/{quote(nd)}/{r['type']}/{int(r['vmid'])}/config",
                                    f"configuration de {r['vmid']}", facultatif=True) or {}
                invites.append((r, cfg))
        finally:
            self._fermer(s)
        nom_cluster = next((x.get("name") for x in statut if isinstance(x, dict) and x.get("type") == "cluster"), None)
        cl = rel.ajouter(Objet("cluster", "cluster", nettoyer(nom_cluster or self.cible.get("hote") or "proxmox"), {
            "plateforme": "proxmox", "version": version.get("version"), "nom_cluster": nettoyer(nom_cluster) or None,
            "noeuds": len(noeuds)}))
        o_noeuds, ponts = {}, {}
        for n in noeuds:
            nom = n["node"]
            st, net = details.get(nom, ({}, []))
            cpu = st.get("cpuinfo") if isinstance(st.get("cpuinfo"), dict) else {}
            mem = st.get("memory") if isinstance(st.get("memory"), dict) else {}
            h = rel.ajouter(Objet("hote", f"node/{nom}", nom, {
                "nom_systeme": nom, "plateforme": "proxmox", "processeur": nettoyer(cpu.get("model")) or None,
                "coeurs": _entier(cpu.get("cpus")), "memoire_mio": (_entier(mem.get("total")) or 0) // 1048576 or None,
                "systeme": nettoyer(st.get("pveversion")) or None, "noyau": noyau(st)},
                {"etat": n.get("status")}))
            o_noeuds[nom] = h
            rel.lier(h, "membre_de", cl)
            self._reseau_noeud(rel, h, nom, net, ponts)
        o_stock = {}
        for r in ress:
            if not isinstance(r, dict) or r.get("type") != "storage" or not isinstance(r.get("storage"), str):
                continue
            partage = _bool(r.get("shared"))
            ref = f"storage/{r['storage']}" if partage else f"storage/{r.get('node')}/{r['storage']}"
            o = o_stock.get(ref) or rel.ajouter(Objet("datastore", ref, nettoyer(r["storage"]), {
                "type": nettoyer(r.get("plugintype")) or None, "partage": partage},
                {"capacite_octets": _entier(r.get("maxdisk")), "utilise_octets": _entier(r.get("disk"))}))
            o_stock[ref] = o
            if r.get("node") in o_noeuds:
                rel.lier(o_noeuds[r["node"]], "monte", o)
        for v in vnets:
            if isinstance(v, dict) and isinstance(v.get("vnet"), str):
                o = rel.ajouter(Objet("reseau", f"sdn/{v['vnet']}", nettoyer(v.get("alias") or v["vnet"]), {
                    "type": "vnet SDN", "zone": v.get("zone"), "vlan": _entier(v.get("tag"))}))
                rel.lier(o, "membre_de", cl)
        for r, cfg in invites:
            self._invite(rel, r, cfg, o_noeuds, ponts, o_stock)
        return rel

    def _reseau_noeud(self, rel, h, nom, net, ponts):
        cartes = {}
        for i in net:
            if not isinstance(i, dict) or not isinstance(i.get("iface"), str) or not _IFACE.match(i["iface"]):
                continue
            t, n = i.get("type"), i["iface"]
            if t in ("bridge", "OVSBridge"):
                o = rel.ajouter(Objet("commutateur_virtuel", f"{nom}/{n}", f"{n} ({nom})", {
                    "type": "pont Linux" if t == "bridge" else "pont Open vSwitch",
                    "vlan_aware": _bool(i.get("bridge_vlan_aware")), "ips": [i["cidr"]] if i.get("cidr") else []},
                    {"actif": _bool(i.get("active"))}))
                rel.lier(o, "porte", h)
                ponts[(nom, n)] = (o, i)
            elif t in ("eth", "bond", "vlan", "OVSBond", "OVSIntPort"):
                o = rel.ajouter(Objet("interface", f"{nom}/{n}", n, {
                    "type": {"eth": "physique", "bond": "agregat", "OVSBond": "agregat"}.get(t, "vlan"),
                    "vlan_id": _entier(i.get("vlan-id")), "ips": [i["cidr"]] if i.get("cidr") else [],
                    "esclaves": nettoyer(i.get("slaves")) or None, "voisins": []}, {"actif": _bool(i.get("active"))}))
                rel.lier(o, "interface_de", h)
                cartes[n] = o
        for (nd, _n), (o, i) in list(ponts.items()):
            if nd != nom:
                continue
            for p in str(i.get("bridge_ports") or "").split():
                base = p.split(".", 1)[0]
                if p in cartes:
                    rel.lier(o, "remonte_par", cartes[p])
                elif base in cartes:
                    rel.lier(o, "remonte_par", cartes[base])
        for o in cartes.values():
            for esclave in str(o.attributs.get("esclaves") or "").split():
                if esclave in cartes:
                    rel.lier(o, "remonte_par", cartes[esclave])

    def _invite(self, rel, r, cfg, o_noeuds, ponts, o_stock):
        typ, vmid, nd = r["type"], int(r["vmid"]), r.get("node")
        cartes, macs, disques = [], [], []
        for k, v in sorted(cfg.items()):
            if re.match(r"^net\d{1,2}$", k) and isinstance(v, str):
                c = carte_pve(v, typ)
                cartes.append(c)
                if c["mac"]:
                    macs.append(c["mac"])
            elif _DISQUE.match(k) and isinstance(v, str) and ":" in v.split(",", 1)[0]:
                stock, _, vol = v.split(",", 1)[0].partition(":")
                taille = next((x[5:] for x in v.split(",") if x.startswith("size=")), None)
                disques.append({"periph": k, "stockage": stock[:64], "volume": vol[:200], "taille": taille})
        uuid = None
        sm = cfg.get("smbios1")
        if isinstance(sm, str):
            m = re.search(r"uuid=([0-9a-fA-F-]{36})", sm)
            uuid = m.group(1).lower() if m else None
        nom = nettoyer(cfg.get("name") or cfg.get("hostname") or r.get("name") or str(vmid))
        o = rel.ajouter(Objet("vm" if typ == "qemu" else "conteneur", f"{typ}/{vmid}", nom, {
            "plateforme": "proxmox", "vmid": vmid, "uuid": uuid, "modele_vm": bool(_bool(r.get("template"))),
            "vcpu": (_entier(cfg.get("cores")) or 1) * (_entier(cfg.get("sockets")) or 1),
            "memoire_mio": _entier(cfg.get("memory")), "systeme": nettoyer(cfg.get("ostype")) or None,
            "macs": macs, "cartes": cartes, "disques": disques}, {"etat": r.get("status")}))
        if nd in o_noeuds:
            rel.lier(o, "heberge_par", o_noeuds[nd])
        for c in cartes:
            p = ponts.get((nd, c.get("pont")))
            if p is not None:
                rel.lier(o, "connecte_a", p[0], vlan=c.get("vlan"))
        for d in disques:
            for ref in (f"storage/{d['stockage']}", f"storage/{nd}/{d['stockage']}"):
                if ref in o_stock:
                    rel.lier(o, "stocke_sur", o_stock[ref])
                    break


def noyau(st: dict) -> str | None:
    """Noyau du nœud : `current-kernel` {sysname, release} (PVE 9 : `kversion` a quitté le schéma), sinon `kversion`."""
    ck = st.get("current-kernel")
    if isinstance(ck, dict) and isinstance(ck.get("release"), str):
        return nettoyer(f"{ck.get('sysname') or 'Linux'} {ck['release']}")[:200]
    return nettoyer(st.get("kversion")) or None


def carte_pve(v: str, typ: str) -> dict:
    """« virtio=BC:24:11:…,bridge=vmbr0,tag=20,firewall=1 » (qemu) ou « name=eth0,bridge=vmbr0,hwaddr=…,ip=…,tag=… »
    (lxc) → {modele, mac, pont, vlan, trunks, ip}."""
    d = {}
    for morceau in v.split(","):
        k, _, x = morceau.partition("=")
        d[k.strip()] = x.strip()
    modele = mac = None
    if typ == "qemu":
        for k in ("virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "ne2k_pci", "pcnet", "i82551", "i82557b",
                  "i82559er", "ne2k_isa"):
            if k in d:
                modele, mac = k, d[k]
                break
        mac = mac or d.get("macaddr")
    else:
        mac = d.get("hwaddr")
        modele = d.get("name")
    return {"modele": modele, "mac": normaliser_mac(mac), "pont": d.get("bridge") or None,
            "vlan": _entier(d.get("tag")), "trunks": d.get("trunks") or None, "ip": d.get("ip") or None}
