"""Ventana principal de la GUI (MOD-4/4.2): Tk + ttk.Notebook, una pestaña por servicio.

Reglas de negocio: ninguna. La GUI solo captura entradas, valida con la fachada
(``kmssuite.core.service``) y muestra resultados. Las llamadas de red/Disco corren
en un hilo y la respuesta vuelve a la UI con ``root.after`` (la UI nunca se bloquea).
"""
from __future__ import annotations

import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from kmssuite.common.keywrap import IntegrityError
from kmssuite.common.settings import ConfigError
from kmssuite.core.service import (AppServices, InputError)
from kmssuite.gui import i18n
from kmssuite.kms.client import KmsRemoteError
from kmssuite.kms.core import KmsError
from kmssuite.prov.client import KeyRejected
from kmssuite.wpa.handshake import HandshakeError

# Longitud máxima de la passphrase WPA (misma regla que deploy/deploy.sh).
PASSPHRASE_MIN = 8
PASSPHRASE_MAX = 63


class App(tk.Tk):
    """Ventana principal: Notebook con las pestañas Conexión/Mini-KMS/Provisión/WPA2/Ajustes."""

    def __init__(self, services: AppServices | None = None):
        super().__init__()
        self.title(i18n.t("app_title"))
        self.minsize(720, 560)
        self.services = services or AppServices()
        self._busy = False

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)
        self._construir_conexion()
        self._construir_kms()
        self._construir_prov()
        self._construir_wpa()
        self._construir_ajustes()

        self._barra = ttk.Progressbar(self, mode="indeterminate")
        self._barra.pack(fill="x", side="bottom")
        self._estado = tk.StringVar(value=i18n.t("listo"))
        ttk.Label(self, textvariable=self._estado, anchor="w").pack(fill="x", side="bottom")

    # ---------- infraestructura común ----------
    def _log(self, texto: str) -> None:
        """Añade una línea al registro de actividad (pestaña Ajustes)."""
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", texto + "\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def _run_async(self, trabajo, al_final: callable) -> None:
        """Ejecuta trabajo() en un hilo; al_final(result, error) vuelve a la UI vía after."""
        if self._busy:
            return
        self._busy = True
        self._barra.start()
        self._estado.set(i18n.t("guardando"))
        self._deshabilitar(True)

        def _worker() -> None:
            try:
                resultado = trabajo()
                self.after(0, lambda: al_final(resultado, None))
            except Exception as exc:  # noqa: BLE001 - se notifica en la UI
                self.after(0, lambda: al_final(None, exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _deshabilitar(self, ocupado: bool) -> None:
        """Habilita/deshabilita los widgets mientras hay una operación en curso."""
        state = "disabled" if ocupado else "normal"
        for widget in self.winfo_children():
            self._set_state(widget, state)
        if not ocupado:
            self._barra.stop()
            self._estado.set(i18n.t("listo"))

    @staticmethod
    def _set_state(widget: tk.Widget, state: str) -> None:
        try:
            widget.configure(state=state)
        except tk.TclError:
            pass
        for hijo in widget.winfo_children():
            App._set_state(hijo, state)

    def _error(self, exc: BaseException, titulo: str, clave_sugerencia: str) -> None:
        """Mapea una excepción a un diálogo con mensaje + acción sugerida (en español)."""
        sugerencia = i18n.t(clave_sugerencia)
        messagebox.showerror(f"{titulo}: {exc}", f"{i18n.t('accion_sugerida')}: {sugerencia}")
        self._log(f"[{titulo}] {exc}")

    def _ok(self, texto: str) -> None:
        self._log(texto)

    # ---------- pestaña Conexión ----------
    def _construir_conexion(self) -> None:
        pan = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(pan, text=i18n.t("tab_conexion"))

        frm = ttk.Frame(pan)
        frm.pack(fill="x")
        ttk.Label(frm, text=i18n.t("host")).grid(row=0, column=0, sticky="w")
        self.ent_host = ttk.Entry(frm, width=30)
        self.ent_host.grid(row=0, column=1, sticky="we", padx=4)
        ttk.Label(frm, text=i18n.t("puerto")).grid(row=1, column=0, sticky="w")
        self.ent_puerto = ttk.Entry(frm, width=30)
        self.ent_puerto.grid(row=1, column=1, sticky="we", padx=4)
        ttk.Label(frm, text=i18n.t("token")).grid(row=2, column=0, sticky="w")
        self.ent_token = ttk.Entry(frm, width=30, show="*")
        self.ent_token.grid(row=2, column=1, sticky="we", padx=4)
        frm.columnconfigure(1, weight=1)

        ttk.Button(pan, text=i18n.t("conectar"), command=self._probar_conexion).pack(anchor="w", pady=8)
        self.lbl_coneccion = ttk.Label(pan, text=i18n.t("no_conectado"))
        self.lbl_coneccion.pack(anchor="w")
        # Pista de accesibilidad: la conexión se informa también por texto (no solo color).

    def _probar_conexion(self) -> None:
        host = self.ent_host.get().strip() or "127.0.0.1"
        puerto = int(self.ent_puerto.get().strip() or 9001)
        token = self.ent_token.get().strip()
        if not token:
            self._error(ConfigError("falta el token (KMS_TOKEN)"), i18n.t("config_error"),
                        "sugerencia_config")
            return

        def trabajo() -> dict:
            from kmssuite.kms.client import KmsClient
            cli = KmsClient(host, puerto, token, timeout=5.0)
            return cli.status()

        def al_final(res, exc) -> None:
            if exc is not None:
                self.lbl_coneccion.configure(text=i18n.t("no_conectado"))
                self._error(exc, i18n.t("remoto_error"), "sugerencia_remoto")
                return
            self.lbl_coneccion.configure(text=i18n.t("conectado"))
            self._ok(i18n.t("conexión_ok", host=host, puerto=puerto))

        self._run_async(trabajo, al_final)

    # ---------- pestaña Mini-KMS ----------
    def _construir_kms(self) -> None:
        pan = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(pan, text=i18n.t("tab_kms"))

        frm = ttk.Frame(pan)
        frm.pack(fill="x")
        ttk.Label(frm, text=i18n.t("objeto_id")).grid(row=0, column=0, sticky="w")
        self.ent_obj_id = ttk.Entry(frm, width=30)
        self.ent_obj_id.grid(row=0, column=1, sticky="we", padx=4)
        ttk.Label(frm, text=i18n.t("archivo")).grid(row=1, column=0, sticky="w")
        self.ent_archivo = ttk.Entry(frm, width=30)
        self.ent_archivo.grid(row=1, column=1, sticky="we", padx=4)
        ttk.Button(frm, text=i18n.t("examinar"), command=self._elegir_archivo).grid(row=1, column=2)
        frm.columnconfigure(1, weight=1)

        botones = ttk.Frame(pan)
        botones.pack(fill="x", pady=6)
        ttk.Button(botones, text=i18n.t("put"), command=self._put).pack(side="left", padx=2)
        ttk.Button(botones, text=i18n.t("get"), command=self._get).pack(side="left", padx=2)
        ttk.Button(botones, text=i18n.t("rotate"), command=self._rotate).pack(side="left", padx=2)
        ttk.Button(botones, text=i18n.t("list"), command=self._listar).pack(side="left", padx=2)

        self.txt_salida = tk.Text(pan, height=10, state="disabled")
        self.txt_salida.pack(fill="both", expand=True)

    def _elegir_archivo(self) -> None:
        ruta = filedialog.askopenfilename(parent=self)
        if ruta:
            self.ent_archivo.delete(0, "end")
            self.ent_archivo.insert(0, ruta)

    def _put(self) -> None:
        obj_id = self.ent_obj_id.get().strip()
        archivo = self.ent_archivo.get().strip()
        if not obj_id:
            self._error(InputError(i18n.t("sin_objeto")), i18n.t("input_error"), "sugerencia_input")
            return
        if not archivo or not Path(archivo).is_file():
            self._error(InputError(i18n.t("sin_archivo")), i18n.t("input_error"), "sugerencia_input")
            return

        def trabajo() -> str:
            return self.services.put(obj_id, Path(archivo).read_bytes(), overwrite=True)

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self._salida(i18n.t("put_ok", id=res))
            self._ok(i18n.t("put_ok", id=res))

        self._run_async(trabajo, al_final)

    def _get(self) -> None:
        obj_id = self.ent_obj_id.get().strip()
        if not obj_id:
            self._error(InputError(i18n.t("sin_objeto")), i18n.t("input_error"), "sugerencia_input")
            return

        def trabajo() -> bytes:
            return self.services.get(obj_id)

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self._salida(res.decode("utf-8", errors="replace"))
            self._ok(i18n.t("get_ok", id=obj_id, n=len(res)))

        self._run_async(trabajo, al_final)

    def _rotate(self) -> None:
        def trabajo() -> int:
            return self.services.rotate()

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self._salida(i18n.t("rotate_ok", v=res))
            self._ok(i18n.t("rotate_ok", v=res))

        self._run_async(trabajo, al_final)

    def _listar(self) -> None:
        def trabajo() -> list[dict]:
            return self.services.list_objects()

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            for obj in res:
                self._salida(f"{obj['id']}\tkek=v{obj['kek_version']}\t{obj['size']} B")
            self._ok(i18n.t("list_ok", n=len(res)))

        self._run_async(trabajo, al_final)

    def _salida(self, texto: str) -> None:
        self.txt_salida.configure(state="normal")
        self.txt_salida.insert("end", texto + "\n")
        self.txt_salida.see("end")
        self.txt_salida.configure(state="disabled")

    def _mapear_error(self, exc: BaseException) -> None:
        """Convierte excepciones del núcleo en diálogos con sugerencia (en español)."""
        mapa = [
            (ConfigError, "config_error", "sugerencia_config"),
            (InputError, "input_error", "sugerencia_input"),
            (KeyRejected, "rechazada", "sugerencia_rechazada"),
            (HandshakeError, "handshake_error", "sugerencia_handshake"),
            (IntegrityError, "integridad", "sugerencia_integridad"),
            (KmsRemoteError, "remoto_error", "sugerencia_remoto"),
            (KmsError, "kms_error", "sugerencia_kms"),
        ]
        for tipo, titulo, sugerencia in mapa:
            if isinstance(exc, tipo):
                self._error(exc, i18n.t(titulo), i18n.t(sugerencia))
                return
        self._error(exc, i18n.t("desconocido"), "sugerencia_desconocido")

    # ---------- pestaña Provisión ----------
    def _construir_prov(self) -> None:
        pan = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(pan, text=i18n.t("tab_prov"))

        frm = ttk.Frame(pan)
        frm.pack(fill="x")
        ttk.Label(frm, text=i18n.t("cliente_id")).grid(row=0, column=0, sticky="w")
        self.ent_cliente = ttk.Entry(frm, width=30)
        self.ent_cliente.grid(row=0, column=1, sticky="we", padx=4)
        frm.columnconfigure(1, weight=1)

        ttk.Button(pan, text=i18n.t("registrar"), command=self._registrar).pack(anchor="w", pady=6)
        ttk.Button(pan, text=i18n.t("listar_clientes"), command=self._listar_clientes).pack(anchor="w")
        ttk.Label(pan, text=i18n.t("kek_salida")).pack(anchor="w", pady=(10, 0))
        self.txt_kek = tk.Text(pan, height=4, state="disabled")
        self.txt_kek.pack(fill="x")

    def _registrar(self) -> None:
        cliente = self.ent_cliente.get().strip()
        if not cliente:
            self._error(InputError("falta el id de cliente"), i18n.t("input_error"), "sugerencia_input")
            return

        def trabajo() -> bytes:
            return self.services.register_client(cliente)

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self.txt_kek.configure(state="normal")
            self.txt_kek.delete("1.0", "end")
            self.txt_kek.insert("end", res.hex())
            self.txt_kek.configure(state="disabled")
            self._ok(i18n.t("cliente_ok", id=cliente))

        self._run_async(trabajo, al_final)

    def _listar_clientes(self) -> None:
        def trabajo() -> list[str]:
            return self.services.list_clients()

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self._ok(i18n.t("clientes_ok", ids=", ".join(res) or "(ninguno)"))

        self._run_async(trabajo, al_final)

    # ---------- pestaña WPA2 ----------
    def _construir_wpa(self) -> None:
        pan = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(pan, text=i18n.t("tab_wpa"))

        frm = ttk.Frame(pan)
        frm.pack(fill="x")
        filas = [("passphrase", "ent_wpa_pass"), ("ssid", "ent_wpa_ssid"),
                 ("ap_mac", "ent_wpa_ap"), ("sta_mac", "ent_wpa_sta")]
        for i, (etiqueta, attr) in enumerate(filas):
            ttk.Label(frm, text=i18n.t(etiqueta)).grid(row=i, column=0, sticky="w")
            setattr(self, attr, ttk.Entry(frm, width=30))
            getattr(self, attr).grid(row=i, column=1, sticky="we", padx=4)
            if etiqueta == "passphrase":
                getattr(self, attr).configure(show="*")
        frm.columnconfigure(1, weight=1)

        botones = ttk.Frame(pan)
        botones.pack(fill="x", pady=8)
        ttk.Button(botones, text=i18n.t("handshake"), command=self._handshake).pack(side="left", padx=2)
        ttk.Button(botones, text=i18n.t("handshake_fail"), command=self._handshake_fail).pack(side="left", padx=2)
        self.txt_wpa = tk.Text(pan, height=8, state="disabled")
        self.txt_wpa.pack(fill="both", expand=True)

    def _handshake(self) -> None:
        frase = self.ent_wpa_pass.get()
        ssid = self.ent_wpa_ssid.get().strip() or "KmsLab"
        ap = self.ent_wpa_ap.get().strip() or "aa:bb:cc:00:00:01"
        sta = self.ent_wpa_sta.get().strip() or "aa:bb:cc:00:00:02"
        if not PASSPHRASE_MIN <= len(frase) <= PASSPHRASE_MAX:
            self._error(InputError(f"la passphrase debe tener entre {PASSPHRASE_MIN} y {PASSPHRASE_MAX} caracteres"),
                        i18n.t("input_error"), "sugerencia_input")
            return

        def trabajo():
            return self.services.wpa_handshake_local(frase, ssid, ap, sta)

        def al_final(res, exc) -> None:
            if exc is not None:
                self._mapear_error(exc)
                return
            self._wpa_salida(i18n.t("ptk_derivada", kck=len(res.kck), kek=len(res.kek), tk=len(res.tk)))
            self._wpa_salida(i18n.t("gtk_instalada", n=res.gtk_len))
            self._ok(i18n.t("gtk_instalada", n=res.gtk_len))

        self._run_async(trabajo, al_final)

    def _handshake_fail(self) -> None:
        frase = self.ent_wpa_pass.get() or "frase-corta"
        ssid = self.ent_wpa_ssid.get().strip() or "KmsLab"

        def trabajo():
            self.services.wpa_handshake_local_fail(frase, ssid)
            return None

        def al_final(res, exc) -> None:
            # wpa_handshake_local_fail retorna None cuando el AP RECHAZA la passphrase
            # equivocada (HandshakeError o cierre de conexión, traducidos a rechazo).
            # Cualquier excepción inesperada se trata como fallo y se notifica.
            if exc is not None:
                self._error(exc, i18n.t("handshake_error"), "sugerencia_handshake")
                return
            self._wpa_salida(i18n.t("handshake_fallido_esperado"))
            self._ok(i18n.t("handshake_fallido_esperado"))

        self._run_async(trabajo, al_final)

    def _wpa_salida(self, texto: str) -> None:
        self.txt_wpa.configure(state="normal")
        self.txt_wpa.insert("end", texto + "\n")
        self.txt_wpa.see("end")
        self.txt_wpa.configure(state="disabled")

    # ---------- pestaña Ajustes/Logs ----------
    def _construir_ajustes(self) -> None:
        pan = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(pan, text=i18n.t("tab_ajustes"))

        frm = ttk.Frame(pan)
        frm.pack(fill="x")
        ttk.Label(frm, text=i18n.t("idioma")).grid(row=0, column=0, sticky="w")
        self.cmb_idioma = ttk.Combobox(frm, values=list(i18n.idiomas_disponibles()), state="readonly", width=8)
        self.cmb_idioma.set(i18n.idioma_actual())
        self.cmb_idioma.grid(row=0, column=1, sticky="w", padx=4)
        self.cmb_idioma.bind("<<ComboboxSelected>>", self._cambiar_idioma)

        ttk.Label(pan, text=i18n.t("log")).pack(anchor="w", pady=(10, 0))
        self.txt_log = tk.Text(pan, height=16, state="disabled")
        self.txt_log.pack(fill="both", expand=True)

    def _cambiar_idioma(self, _event=None) -> None:
        i18n.set_idioma(self.cmb_idioma.get())
        self.title(i18n.t("app_title"))


def run() -> int:
    """Crea la ventana y arranca el bucle principal de Tk; devuelve el código de salida."""
    app = App()
    app.mainloop()
    return 0


def main() -> int:
    """Alias de run() para el empaquetado con PyInstaller (gui/app.py como script)."""
    return run()


if __name__ == "__main__":
    sys.exit(main())