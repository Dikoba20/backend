from django.urls import path
from . import views

urlpatterns = [
    # ── TEST ──────────────────────────────────────────────────────────────────
    path('test/',                                       views.test_connection),

    # ── AUTH ──────────────────────────────────────────────────────────────────
    path('inscription/',                                views.inscription),
    path('verifier-otp/',                               views.verifier_otp),
    path('connexion/',                                  views.connexion),
    path('renvoyer-otp/',                               views.renvoyer_otp),
    path('mot-de-passe-oublie/',                        views.mot_de_passe_oublie),
    path('verifier-otp-reset/',                         views.verifier_otp_reset),
    path('reinitialiser-pin/',                          views.reinitialiser_pin),

    # ── PROFIL ────────────────────────────────────────────────────────────────
    path('profil/',                                     views.profil),

    # ── VEHICULES ─────────────────────────────────────────────────────────────
    path('vehicules/',                                  views.vehicules),
    path('vehicules/<int:vehicule_id>/',                views.vehicule_detail),

    # ── CONTRATS ──────────────────────────────────────────────────────────────
    path('contrats/',                                   views.contrats),
    path('contrats/calculer-prime/',                    views.calculer_prime),
    path('contrats/<int:contrat_id>/',                  views.contrat_detail),
    path('contrats/<int:contrat_id>/attestation/',      views.attestation_contrat),
    path('contrats/<int:contrat_id>/renouveler/',       views.renouveler_contrat),   # ✅ NOUVEAU

    # ── PAIEMENTS ─────────────────────────────────────────────────────────────
    path('paiements/',                                  views.paiements),
    path('paiements/mobile/',                           views.paiement_mobile),      # ✅ NOUVEAU
    path('paiements/<int:paiement_id>/',                views.paiement_detail),

    # ── SINISTRES ─────────────────────────────────────────────────────────────
    path('sinistres/',                                  views.sinistres),
    path('sinistres/<int:sinistre_id>/',                views.sinistre_detail),

    # ── DOCUMENTS ─────────────────────────────────────────────────────────────
    path('documents/',                                  views.documents),
    path('documents/upload/',                           views.documents_upload),
    path('documents/<int:document_id>/',                views.document_detail),

    # ── NOTIFICATIONS ─────────────────────────────────────────────────────────
    path('notifications/',                              views.notifications),
    path('notifications/<int:notif_id>/lire/',          views.marquer_notification_lue),
]
