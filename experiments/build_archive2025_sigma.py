"""Build explicitly reviewed, non-hash static and API-summary Sigma candidates."""
import hashlib
import json
from pathlib import Path
import re
import uuid

from experiments.build_static_sigma import recipe
from experiments.build_archive2025_r13 import NAMES as R13_NAMES

R19_NAMES = {
    'Archive_Feature_JsSplitArrayEval',
    'Archive_Feature_JsPrototypeAppendAfter',
    'Archive_Feature_JsRollingByteEval',
    'Archive_Feature_JsSymbolCharCodeLoader',
    'Archive_Feature_JsFormCookieSkimmer',
    'Archive_Feature_JsEncodedScriptWriter',
    'Archive_Feature_MetasploitModuleSource',
}

R18_NAMES = {
    'Archive_Feature_PE251G001_Mbrlock',
    'Archive_Feature_PE252G003_Fugrafa',
    'Archive_Feature_PE24G004_Ulise',
    'Archive_Feature_PE252G004_Juko',
    'Archive_Feature_PE23G002_Hoax',
    'Archive_Feature_PE24G007_Agent',
    'Archive_Feature_PE252G006_Generickdz',
    'Archive_Feature_PE252G007_Lmir',
    'Archive_Feature_PE252G010_Zusy',
    'Archive_Feature_PE24G011_Generic',
    'Archive_Feature_PE23G004_Mixed',
    'Archive_Feature_PE24G014_Generic',
    'Archive_Feature_PE23G009_Generic',
    'Archive_Feature_PE23G011_Gobot',
    'Archive_Feature_PE24G017_Fragtor',
    'Archive_Feature_PE24G019_Zusy',
    'Archive_Feature_PE251G014_76082b',
    'Archive_Feature_PE252G022_VBGeneric',
    'Archive_Feature_PE23G019_QQpass',
    'Archive_Feature_PE23G020_Generic',
    'Archive_Feature_PE251G019_Drixed',
    'Archive_Feature_PE23G021_Generic',
    'Archive_Feature_PE23G022_Generickdz',
    'Archive_Feature_PE24G022_Generic',
    'Archive_Feature_PE252G026_Nevereg',
    'Archive_Feature_PE23G023_Agent',
    'Archive_Feature_PE252G027_Picsys',
    'Archive_Feature_PE252G031_TinyBanker',
    'Archive_Feature_PE23G027_Msilperseus',
    'Archive_Feature_PE252G033_Lmir',
    'Archive_Feature_PE252G035_Barys',
    'Archive_Feature_PE252G036_Agent',
    'Archive_Feature_PE251G032_Agent',
    'Archive_Feature_PE23G029_Mira',
    'Archive_Feature_PE24G035_Agent',
    'Archive_Feature_PE24G039_Generic',
    'Archive_Feature_PE23G036_Mira',
    'Archive_Feature_PE24G041_Avlj',
    'Archive_Feature_PE24G042_Fareit',
    'Archive_Feature_PE252G045_Changeup',
    'Archive_Feature_PE24G043_Dinwod',
    'Archive_Feature_PE252G048_Bymqszfb',
    'Archive_Feature_PE252G049_Urelas',
    'Archive_Feature_PE252G051_Ulise',
    'Archive_Feature_PE23G048_Urelas',
    'Archive_Feature_PE23G051_Urelas',
    'Archive_Feature_PE23G052_Msilkrypt',
    'Archive_Feature_PE251G045_Acnu',
    'Archive_Feature_PE23G054_Unruy',
    'Archive_Feature_PE23G055_Padodor',
    'Archive_Feature_PE252G055_Agent',
    'Archive_Feature_PE251G048_Zusy',
    'Archive_Feature_PE252G057_Changeup',
    'Archive_Feature_ELF252G058_Mixed',
    'Archive_Feature_ELF23G060_Dakkatoni',
    'Archive_Feature_LNK24G051_LNKAgent',
    'Archive_Feature_ELF251G053_Mixed',
    'Archive_Feature_ELF24G052_Mirai',
    'Archive_Feature_ELF251G056_Mirai',
    'Archive_Feature_ELF24G053_Mirai',
    'Archive_Feature_ELF251G057_Mixed',
    'Archive_Feature_ELF251G058_Mixed',
    'Archive_Feature_ELF251G061_Mixed',
}

R17_NAMES = {
    'Archive_Feature_ElfWatchdogFetch',
    'Archive_Feature_ElfBotCommandFetch',
    'Archive_Feature_MultiStoreGrabLoader',
    'Archive_Feature_HookBotReport',
    'Archive_Feature_RansomTaskPolicy',
    'Archive_Feature_WalletClipUpload',
    'Archive_Feature_RatAnalysisTask',
    'Archive_Feature_ShadowCatalogRansom',
    'Archive_Feature_LogHookPasswordBot',
    'Archive_Feature_WebhookBrowserDumps',
    'Archive_Feature_StealerProtectionTask',
    'Archive_Feature_HookCaptureTransfer',
    'Archive_Feature_ClipperCookieHook',
    'Archive_Feature_ReflectiveRemoteCapture',
    'Archive_Feature_RemoteCardSandbox',
    'Archive_Feature_VaultStealerUpload',
    'Archive_Feature_VaultHookExclusions',
    'Archive_Feature_ChromeShellMail',
    'Archive_Feature_BrowserMailAttachment',
    'Archive_Feature_BrowserKeyWebhook',
    'Archive_Feature_DualDecryptRemoteLog',
    'Archive_Feature_HollowingShellContext',
    'Archive_Feature_TokenWalletFlood',
}

R16_NAMES = {
    'Archive_Feature_WalletDocumentUpload',
    'Archive_Feature_BrowserPasswordStaging',
    'Archive_Feature_DualBrowserGrabHook',
    'Archive_Feature_TokenCardCollector',
    'Archive_Feature_RemoteKeylogRansom',
    'Archive_Feature_MailHookCapture',
    'Archive_Feature_BrowserWebhookCapture',
    'Archive_Feature_TaskDdosClient',
    'Archive_Feature_VbaAutoRemoteThread',
    'Archive_Feature_TokenBillingWebhook',
    'Archive_Feature_HollowingDebugProject',
}

R15_NAMES = {
    'Archive_Feature_VoidWininitDownload',
    'Archive_Feature_ReflectiveKeyLogLoader',
    'Archive_Feature_WifiGrabMailTemplate',
    'Archive_Feature_DiscordMessageWebhookTemplate',
    'Archive_Feature_EncodedMailboxTimer',
    'Archive_Feature_ShippingDocumentLogin',
    'Archive_Feature_PdfGameGeneratorCluster',
}

R14_NAMES = {
    'Archive_Feature_PdfPbwMirrorLinks',
    'Archive_Feature_PdfNumericMirrorLinks',
    'Archive_Feature_PdfAwardMirrorLinks',
    'Archive_Feature_PdfGameRewardLinks',
    'Archive_Feature_DiscordAccountWebhookScript',
}

ROOT = Path(__file__).resolve().parents[1]
R12_SPECS = json.loads((ROOT / 'experiments/archive2025_r12_specs.json').read_bytes())
R12_NAMES = {row['name'] for row in R12_SPECS}
API_CASES = {
    'Archive_Feature_ObfuscatedServiceDropper': [
        'GetTempFileNameW', 'WriteFile', 'CreateProcessW', 'OpenSCManagerW', 'CreateServiceW', 'ShellExecuteW'],
    'Archive_Feature_LoaderRepacker': [
        'OpenProcess', 'ResumeThread', 'VirtualAlloc', 'DuplicateTokenEx', 'SetThreadToken',
        'CreateProcessAsUserW', 'WTSEnumerateProcessesW'],
    'Archive_Feature_VuwPackedPE': [
        'SetFirmwareEnvironmentVariableA', 'CreateNamedPipeA', 'GetNamedPipeHandleStateA',
        'GetBitmapBits', 'GetMessageTime'],
    'Feedback_Feature_PingPongClient': [
        'CreateProcessA', 'GetTempFileNameA', 'ShellExecuteA', 'connect', 'recv'],
    'Archive_Feature_DualSectionLauncher': [
        'DeviceIoControl', 'connect', 'send', 'GetAdaptersAddresses'],
    'Archive_Feature_PokerDnsScreen': [
        'BitBlt', 'GetDIBits', 'GetAdaptersInfo', 'connect', 'send'],
    'Archive_Feature_BuddyTransfer': [
        'HttpOpenRequestA', 'InternetReadFile', 'WriteFile', 'CreateProcessA', 'CreateMutexA', 'RegSetValueExA'],
    'Archive_Feature_PowerShellKeylogMail': ['GetAsyncKeyState', 'GetKeyboardState', 'ToUnicode'],
    'Archive_Feature_SaintgangCollection': ['ReadAllText', 'GetFiles', 'Copy', 'UploadFile'],
    'Archive_Feature_XllMediaStager': ['URLDownloadToFileW', 'ShellExecuteExW'],
    'Archive_Feature_OnionCommandClient': ['connect', 'recv', 'RegSetValueExA', 'WriteFile'],
    'Archive_Feature_BbcctNetworkCleanup': ['InternetReadFile', 'ShellExecuteA', 'connect'],
    'Archive_Feature_TelemetryFodhelperStage': ['CopyFileW', 'CreateProcessW', 'SHGetFolderPathW'],
    'Archive_Feature_User32BatchPolicyStage': ['CreateProcessA', 'WriteFile', 'ShellExecuteExA'],
    'Archive_Feature_TermServiceWinsArtifacts': ['InternetReadFile', 'ShellExecuteA', 'RegSetValueExA'],
    'Archive_Feature_BlackshadesReportArtifacts': ['GetAsyncKeyState', 'URLDownloadToFileA', 'ShellExecuteA'],
    'Archive_Feature_KeylogRemoteThread': ['RtlCreateUserThread', 'CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory', 'RegSetValueExA'],
    'Archive_Feature_PasswordGuardInjectionArtifacts': ['WriteProcessMemory', 'VirtualAllocEx', 'RegSetValueExA'],
    'Archive_Feature_DelphiKeylogCommandArtifacts': ['GetAsyncKeyState', 'URLDownloadToFileW', 'ShellExecuteW'],
    'Archive_Feature_SbuddyCollectionArtifacts': ['GrabOutlook', 'GetPasswords', 'GetCookies', 'SendDiscordWebhookMultipart'],
}


def build():
    import yaml
    source_roots = [ROOT / 'rules/yara/archive2025_candidates', ROOT / 'rules/yara/batch_candidates']
    metadata = {r['rule_id']: r for base in source_roots
                for r in json.loads((base / 'metadata.json').read_bytes())}
    blocks = []
    for source in sorted(p for base in source_roots for p in base.glob('*.yar')):
        parts = re.split(r'(?m)^rule\s+(\w+)\b', source.read_text(encoding='utf-8'))
        blocks.extend((source, *parts[i:i + 2]) for i in range(1, len(parts), 2))
    static_root = ROOT / 'rules/sigma/archive2025_static'
    runtime_root = ROOT / 'rules/sigma/archive2025_runtime'
    static_root.mkdir(exist_ok=True); runtime_root.mkdir(exist_ok=True)
    manifests = {kind: {'schema': 1, 'version': 'archive2025-' + kind + '-v1',
                        'license': 'project-authored and attributed upstream-derived candidates; retain per-rule source notices', 'sample_execution': False,
                        'rules': []} for kind in ('static', 'runtime')}
    recipes = []
    for source, name, body in blocks:
        meta = metadata[name]
        item = recipe(name, body, source.relative_to(ROOT).as_posix())
        if len(item['detection']['condition']) > 1024:
            # Keep expanded threshold logic within the bounded Sigma evaluator.
            detection = item['detection']
            aliases = {key: 's' + str(i) for i, key in enumerate(detection) if key != 'condition'}
            expression = re.sub(r'\b[A-Za-z_]\w*\b',
                                lambda m: aliases.get(m[0], m[0]), detection['condition'])
            assert len(expression) <= 1024
            item['detection'] = {**{aliases[k]: v for k, v in detection.items() if k != 'condition'},
                                 'condition': expression}
        item['rule_kind'] = 'heuristic'; recipes.append(item)
        samples = [meta['source'].split('/static-feature-review')[0].split(';')[0]]
        shared = {'status': 'experimental', 'author': meta['author'],
                  'references': [meta['source']], 'level': 'medium',
                  'falsepositives': ['Authorized research or legitimate software with the same feature/API combination; corroboration required']}
        static_rule = {**shared, 'title': 'AegisAV 2025 Static - ' + name,
                       'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/static/' + name)),
                       'description': 'Non-hash literal and structural predicates, with independently parsed PE imports where required. No YARA matching is invoked and no runtime calls are inferred.',
                       'logsource': {'product': 'aegisav', 'category': 'static_file'},
                       'detection': item['detection'],
                       'x_aegisav': {'feature_set': name, 'rule_kind': 'heuristic', 'samples': samples,
                                    'runtime_behavior_claim': False, 'automatic_malware_verdict_allowed': False,
                                    'reference_label': 'unknown', 'validation': 'original_static_validation_pending',
                                    'rule_origin': meta.get('rule_origin','feedback_candidate'),
                                    **({'upstream_license':meta['license']} if 'license' in meta else {})}}
        runtime_rule = {**shared, 'title': 'AegisAV 2025 API Candidate - ' + name,
                        'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/runtime/' + name)),
                        'description': 'Capability-derived candidate for actual per-process API telemetry. Static imports do not prove these calls occurred; attempts do not prove success. Same-process co-occurrence is required but order and target binding remain unproven.',
                        'logsource': {'product': 'aegisav', 'category': 'process_api_summary'},
                        'detection': {'selection_apis': {'ApiNames|contains|all': ['|' + api.casefold() + '|' for api in API_CASES.get(name, [])]},
                                      'condition': 'selection_apis'},
                        'x_aegisav': {'samples': samples, 'paired_static_feature_set': name,
                                     'required_sensor': 'actual_per_process_user_mode_API_trace',
                                     'basis': ('static_literal_capability_candidate_only' if name in
                                               ('Archive_Feature_PowerShellKeylogMail', 'Archive_Feature_SaintgangCollection', 'Archive_Feature_BlackshadesReportArtifacts', 'Archive_Feature_SbuddyCollectionArtifacts')
                                               else 'static_import_capability_candidate_only'),
                                     'validation': 'unvalidated_on_real_sample_telemetry',
                                     'sequence_order_proven': False, 'call_argument_binding_proven': False,
                                     'automatic_malware_verdict_allowed': False, 'reference_label': 'unknown'}}
        outputs = [('static', static_rule, static_root)]
        if name in API_CASES:
            outputs.append(('runtime', runtime_rule, runtime_root))
        for kind, rule, directory in outputs:
            filename = name.lower() + '.yml'
            raw = yaml.safe_dump(rule, allow_unicode=True, sort_keys=False, width=110).encode('utf-8')
            (directory / filename).write_bytes(raw)
            manifests[kind]['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest(),
                                            'source': meta['source'], 'kind': kind + '_candidate',
                                            'feature_set': name, 'samples': samples,
                                            'validation': rule['x_aegisav']['validation']})
    assert set(API_CASES) | {'Archive_Feature_FrontierFormLure', 'Archive_Feature_AjaxCredentialPost',
                            'Archive_Feature_ExternalMhtmlOleCampaign', 'Archive_Feature_NdswHttpClient',
                            'Archive_Feature_DefenderDisableBatch', 'Archive_Feature_MacroStartupDllStage',
                            'Archive_Feature_MailUpgradeFields', 'Archive_Feature_IndoWebShell',
                            'Archive_Feature_FarmtechCredentialPost', 'Archive_Feature_ExternalOleDocCampaign',
                            'Archive_Feature_BlackshadesReportArtifacts', 'Archive_Feature_UserFormTempStage',
                            'Archive_Feature_DatopMacroCampaign', 'Archive_Feature_PirateInjectorArtifacts',
                            'Archive_Feature_WorkContextPowerShellStage',
                            'Archive_Feature_ClientKeylogPasswords', 'Archive_Feature_PsiXCollectorArtifacts',
                            'Archive_Feature_OptimOleIframeArtifacts', 'Archive_Feature_IotMultiEndpointBundle',
                            'Archive_Feature_PhpSpyCommandConsole', 'Archive_Feature_XiaodiAttachedTemplate',
                            'Archive_Feature_SvchostDropPathScript', 'Archive_Feature_EmbeddedP2PLures',
                            'Archive_Feature_MusnscerCredentialPost', 'Archive_Feature_JonassingCredentialPost',
                            'Archive_Feature_FormspreeCredentialPost',
                            'Archive_Feature_MercurialCollectionArtifacts',
                            'Archive_Feature_CcsuRemoteCommandArtifacts',
                            'Archive_Feature_DcSendFilePluginArtifacts',
                            'Archive_Feature_SbuddyCollectionArtifacts',
                            'Archive_Feature_PdfUplcvCmsLinkFarm',
                            'Archive_Feature_PdfUplcvFeedproxyLure',
                            'Archive_Feature_ManagedRemoteDeleteProtocol',
                            'Archive_Feature_ManagedRunTaskConfigArtifacts',
                            'Archive_Feature_LinuxVersionProtocolArtifacts'} | R12_NAMES | R13_NAMES | R14_NAMES | R15_NAMES | R16_NAMES | R17_NAMES | R18_NAMES | R19_NAMES == {item['feature_set'] for item in recipes}
    catalog = {'schema': 1, 'extractor': 'bounded-literal-named-import-header-v1', 'recipes': recipes,
               'source_assets': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                 for name in sorted({item['source'] for item in recipes})}}
    raw = (json.dumps(catalog, indent=2) + '\n').encode('utf-8')
    (static_root / 'features.json').write_bytes(raw)
    manifests['static']['features_sha256'] = hashlib.sha256(raw).hexdigest()
    for kind, directory in [('static', static_root), ('runtime', runtime_root)]:
        (directory / 'manifest.json').write_text(json.dumps(manifests[kind], indent=2) + '\n', encoding='utf-8')
    web_root = ROOT / 'rules/sigma/archive2025_web'
    web_root.mkdir(exist_ok=True)
    web_rule = {
        'title': 'AegisAV 2025 HTTP - Frontier Campaign Form Submission Attempt',
        'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/web/frontier-form')),
        'status': 'experimental', 'author': 'AegisAV course integration', 'level': 'medium',
        'description': 'Request metadata for the observed campaign form. Requires one actual request with destination, referrer and both form field names; does not establish successful credential theft.',
        'references': ['archive:Malware2025_1/index150/static-form-structure-review'],
        'logsource': {'product': 'aegisav', 'category': 'web_request'},
        'detection': {
            'selection_request': {'Method': 'POST', 'RequestHost': 'www.weebly.com',
                                  'RequestPath': '/weebly/apps/formSubmit.php',
                                  'ReferrerHost': 'frontiermailservicesupdte.weebly.com'},
            'selection_fields': {'FormFieldNames|contains|all': ['|_u783834619867063179|', '|_u579384067984577592|']},
            'condition': 'selection_request and selection_fields'},
        'falsepositives': ['Authorized security training, investigation or exact campaign-form reproductions; contextual review required'],
        'x_aegisav': {'paired_static_feature_set': 'Archive_Feature_FrontierFormLure',
                     'required_sensor': 'actual browser HAR request metadata including Referer and postData.params',
                     'basis': 'observed_static_form_target_and_field_mapping',
                     'validation': 'unvalidated_on_real_request_telemetry',
                     'automatic_malware_verdict_allowed': False, 'reference_label': 'unknown',
                     'sensitive_parameter_values_exported': False}}
    raw = yaml.safe_dump(web_rule, allow_unicode=True, sort_keys=False, width=110).encode('utf-8')
    filename = 'frontier_form_submission.yml'
    (web_root / filename).write_bytes(raw)
    web_manifest = {'schema': 1, 'version': 'archive2025-web-v1',
                    'license': 'project authored; private course use',
                    'rules': [{'file': filename, 'sha256': hashlib.sha256(raw).hexdigest()}]}
    import copy
    for name, title, filename, detection, source in [
        ('Archive_Feature_AjaxCredentialPost', 'Observed Campaign Credential POST Attempt',
         'ajax_credential_post.yml',
         {'selection_request': {'Method': 'POST', 'RequestHost': 'sexscape.org', 'RequestPath': '/post/post.php'},
          'selection_fields': {'FormFieldNames|contains|all': ['|email|', '|password|']},
          'condition': 'selection_request and selection_fields'},
         'archive:Malware2025_1/index18008/static-miss-review-r4'),
        ('Archive_Feature_ExternalMhtmlOleCampaign', 'Observed MHTML Campaign Resource Retrieval Attempt',
         'external_mhtml_campaign_request.yml',
         {'selection_request': {'Method': 'GET', 'RequestHost': 'fidlasdwdsa.online', 'RequestPath': '/sad3e21reas.html'},
          'condition': 'selection_request'},
         'archive:Malware2025_1/index31992/static-miss-review-r4'),
        ('Archive_Feature_MailUpgradeFields', 'Observed Mail Upgrade Form Submission Attempt',
         'mail_upgrade_form_submission.yml',
         {'selection_request': {'Method': 'POST', 'RequestPath|endswith': '/mailb.php'},
          'selection_fields': {'FormFieldNames|contains|all': ['|TYRdgbkNLKBIJgyfcXHBK|', '|HGFDSwrtbczyFGDFSfgh|']},
          'condition': 'selection_request and selection_fields'},
         'archive:Malware2025_1/index14866/static-miss-review-r5'),
        ('Archive_Feature_FarmtechCredentialPost', 'Observed Farmtech Endpoint Credential POST Attempt',
         'farmtech_credential_post.yml',
         {'selection_request': {'Method': 'POST', 'RequestHost': 'farmtechsuppliesnorth.co.uk',
                                'RequestPath': '/wp-admin/includes/image-edt.php'},
          'selection_fields': {'FormFieldNames|contains|all': ['|email|', '|password|']},
          'condition': 'selection_request and selection_fields'},
         'archive:Malware2025_2/index5697/static-miss-review-r5'),
        ('Archive_Feature_ExternalOleDocCampaign', 'Observed OLE Campaign Document Retrieval Attempt',
         'external_ole_document_request.yml',
         {'selection_request': {'Method': 'GET', 'RequestHost': 'ishakjohari.com', 'RequestPath': '/2/try.doc'},
          'condition': 'selection_request'},
         'archive:Malware2025_2/index586/static-miss-review-r5'),
        ('Archive_Feature_XiaodiAttachedTemplate', 'Observed External Macro Template Retrieval Attempt',
         'xiaodi_template_request.yml',
         {'selection_request': {'Method': 'GET', 'RequestHost': 'www.xiaodi8.com', 'RequestPath': '/1.dotm'},
          'condition': 'selection_request'},
         'archive:Malware2025_1/index489/bulk-static-feature-review-r9'),
        ('Archive_Feature_MusnscerCredentialPost', 'Observed Musnscer Campaign Endpoint POST Attempt',
         'musnscer_campaign_post.yml',
         {'selection_request': {'Method': 'POST', 'RequestHost': 'musnsceruk3v.co.uk', 'RequestPath': '/vb/next.php'},
          'condition': 'selection_request'}, 'archive:Malware2025_1/index5767/allowlisted-form-structure-r10'),
        ('Archive_Feature_JonassingCredentialPost', 'Observed Jonassing Campaign Endpoint POST Attempt',
         'jonassing_campaign_post.yml',
         {'selection_request': {'Method': 'POST', 'RequestHost': 'jonassing.cc', 'RequestPath': '/hello/database.php'},
          'condition': 'selection_request'}, 'archive:Malware2025_1/index9389/allowlisted-form-structure-r10'),
        ('Archive_Feature_FormspreeCredentialPost', 'Observed Specific Formspree Campaign Endpoint POST Attempt',
         'formspree_campaign_post.yml',
         {'selection_request': {'Method': 'POST', 'RequestHost': 'formspree.io', 'RequestPath': '/f/mnqlkdov'},
          'condition': 'selection_request'}, 'archive:Malware2025_1/index9402/allowlisted-form-structure-r10'),
        ('Archive_Feature_PdfUplcvCmsLinkFarm', 'Observed Uplcv SEO Redirect Navigation',
         'pdf_uplcv_navigation.yml',
         {'selection_request': {'Method':'GET','RequestPath|endswith':'/uplcv',
           'RequestQueryKeys|contains':'|utm_term|'},'condition':'selection_request'},
         'https://asec.ahnlab.com/en/28431/'),
        ('Archive_Feature_PdfUplcvFeedproxyLure', 'Observed Feedproxy Uplcv Redirect Navigation',
         'pdf_feedproxy_uplcv_navigation.yml',
         {'selection_request': {'Method':'GET','RequestHost':'feedproxy.google.com',
           'RequestPath|contains|all':['/~r/','/~3/'],'RequestPath|endswith':'/uplcv',
           'RequestQueryKeys|contains':'|utm_term|'},'condition':'selection_request'},
         'https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/trojan.pdf.phish.ft'),
    ]:
        row = copy.deepcopy(web_rule)
        row.update(title='AegisAV 2025 HTTP - ' + title,
                   id=str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/web/' + name)),
                   description='Actual request metadata matching the observed static campaign target. Does not prove the page was executed, credentials were received, or an exploit succeeded.',
                   references=[source], detection=detection)
        row['x_aegisav'].update(paired_static_feature_set=name,
                                required_sensor=('actual browser or network HAR request metadata; POST requires structured form field names'
                                                 if 'selection_fields' in detection else 'actual HAR request method, host and path; request body binding unproven'),
                                basis='observed_static_campaign_target_and_request_shape')
        if name in ('Archive_Feature_PdfUplcvCmsLinkFarm','Archive_Feature_PdfUplcvFeedproxyLure'):
            row['x_aegisav'].update(required_sensor='actual HAR request method, host, path and query parameter names; query values excluded',
                                   document_origin_bound=False,successful_redirect_observed=False)
        raw = yaml.safe_dump(row, allow_unicode=True, sort_keys=False, width=110).encode('utf-8')
        (web_root / filename).write_bytes(raw)
        web_manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest()})
    for spec in R12_SPECS:
        if 'http' not in spec:
            continue
        target = spec['http']
        row = {'title': 'AegisAV HTTP Candidate - ' + spec['name'],
               'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/web/' + spec['name'])),
               'status': 'experimental', 'author': 'AegisAV course integration', 'level': 'medium',
               'description': 'Same-request destination and posted field-name conjunction derived from static form/request structure. Actual request telemetry remains unvalidated; does not establish successful submission or theft.',
               'references': [metadata[spec['name']]['source']],
               'logsource': {'product': 'aegisav', 'category': 'web_request'},
               'detection': {'selection_request': {'Method': 'POST', 'RequestHost': target['host'], 'RequestPath': target['path']},
                             'selection_fields': {'FormFieldNames|contains|all': ['|' + name + '|' for name in target['fields']]},
                             'condition': 'selection_request and selection_fields'},
               'falsepositives': ['Authorized simulation, research, or legitimate application reproducing the same destination and field mapping; corroboration required'],
               'x_aegisav': {'paired_static_feature_set': spec['name'], 'reference_label': 'unknown',
                            'basis': 'observed_static_destination_and_field_names',
                            'required_sensor': 'actual HAR request metadata with postData.params in the same request',
                            'validation': 'unvalidated_on_real_request_telemetry',
                            'document_origin_binding_proven': False, 'automatic_malware_verdict_allowed': False,
                            'sensitive_parameter_values_exported': False}}
        filename = spec['name'].lower() + '.yml'
        raw = yaml.safe_dump(row, allow_unicode=True, sort_keys=False, width=110).encode('utf-8')
        (web_root / filename).write_bytes(raw)
        web_manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest()})
    (web_root / 'manifest.json').write_text(json.dumps(web_manifest, indent=2) + '\n', encoding='utf-8')
    sysmon_root = ROOT / 'rules/sigma/archive2025_sysmon'
    sysmon_root.mkdir(exist_ok=True)
    sysmon_manifest = {'schema': 1, 'version': 'archive2025-sysmon-v1',
                      'license': 'project authored; private course use', 'rules': []}
    for name, category, detection in [
        ('Archive_Feature_DefenderDisableBatch', 'process_creation', {
            'selection_image': {'Image|endswith': ['\\powershell.exe', '\\pwsh.exe']},
            'selection_command': {'CommandLine|contains': 'Set-MpPreference'},
            'selection_action_script': {'CommandLine|contains|all': ['DisableScriptScanning', '$true']},
            'selection_action_archive': {'CommandLine|contains|all': ['DisableArchiveScanning', '$true']},
            'condition': 'selection_image and selection_command and 1 of selection_action_*'}),
        ('Archive_Feature_MacroStartupDllStage', 'file_event', {
            'selection_writer': {'Image|endswith': '\\WINWORD.EXE'},
            'selection_file': {'TargetFilename|endswith': '\\Microsoft\\Word\\STARTUP\\Static.dll'},
            'condition': 'selection_writer and selection_file'}),
        ('Archive_Feature_IndoWebShell', 'process_creation', {
            'selection_parent': {'ParentImage|endswith': ['\\php-cgi.exe', '\\httpd.exe']},
            'selection_child': {'Image|endswith': ['\\cmd.exe', '\\powershell.exe']},
            'condition': 'selection_parent and selection_child'}),
        ('Archive_Feature_WorkContextPowerShellStage', 'process_creation', {
            'selection_parent': {'ParentImage|endswith': '\\java.exe'},
            'selection_child': {'Image|endswith': '\\powershell.exe'},
            'selection_command': {'CommandLine|contains|all': [
                'DownloadFile', 'http://fk.openyourass.club/download.exe',
                '%SystemRoot%/Temp/whdwfkwirutkqzl31995.exe']},
            'condition': 'selection_parent and selection_child and selection_command'}),
        ('Archive_Feature_User32BatchPolicyStage', 'process_creation', {
            'selection_image': {'Image|endswith': '\\rundll32.exe'},
            'selection_command': {'CommandLine|contains': 'keyboard,disable'},
            'condition': 'selection_image and selection_command'}),
        ('Archive_Feature_EmbeddedP2PLures', 'file_event', {
            'selection_folder': {'TargetFilename|contains': '\\eMule\\'},
            'selection_lure': {'TargetFilename|endswith': ['\\3D Gamestudio Updatepatch for A6.exe', '\\Adobe_After_Effects_5.0_Crack_Serial.exe']},
            'condition': 'selection_folder and selection_lure'}),
    ]:
        row = {'title': 'AegisAV Behavior Candidate - ' + name,
               'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/archive2025/sysmon/' + name)),
               'status': 'experimental', 'author': 'AegisAV course integration', 'level': 'medium',
               'description': 'Behavior hypothesis derived from reviewed static capabilities. Requires real Windows Sysmon events; the static original does not establish this event occurred or identify a malware family.',
               'references': [metadata[name]['source']],
               'logsource': {'product': 'windows', 'service': 'sysmon', 'category': category},
               'detection': detection,
               'falsepositives': ['Authorized administration, testing, web application tasks or add-in installation; corroboration required'],
               'x_aegisav': {'paired_static_feature_set': name, 'reference_label': 'unknown',
                            'basis': 'static_capability_behavior_hypothesis',
                            'required_sensor': 'real Windows Sysmon events with complete selected fields',
                            'validation': 'unvalidated_on_real_sample_telemetry',
                            'automatic_malware_verdict_allowed': False}}
        filename = name.lower() + '.yml'
        raw = yaml.safe_dump(row, allow_unicode=True, sort_keys=False, width=110).encode('utf-8')
        (sysmon_root / filename).write_bytes(raw)
        sysmon_manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest(),
                                        'source': metadata[name]['source'], 'kind': 'runtime_candidate'})
    (sysmon_root / 'manifest.json').write_text(json.dumps(sysmon_manifest, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'static_sigma': len(recipes), 'API_behavior_sigma_candidates': len(API_CASES),
                      'HTTP_behavior_sigma_candidates': len(web_manifest['rules']),
                      'Sysmon_behavior_sigma_candidates': len(sysmon_manifest['rules']),
                      'uses_yara_matching_as_telemetry': False, 'real_runtime_logs_validated': False}))


if __name__ == '__main__':
    build()
