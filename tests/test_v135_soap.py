"""v1.3.5：SOAP / WSDL 服务面发现的单元测试。

回归的是 RG-SOAP-001 这条缺陷：HTTP 扫描器只认 .do/.jsp/.action 一类后缀，
`/services/*?wsdl` 这种端点到目前为止从来没被请求过 —— 而这类端点普遍不鉴权，
WSDL 直接把 createUser / initSql / isExecuteSql 的方法清单交出去。

真实样本取自企业 HR 系统的 XFire 服务（WSDL 与列表页均为线上实测原样）。
"""

from __future__ import annotations

import pytest

from rotor_goddess.soap import (
    MAX_OPERATIONS_IN_EVIDENCE,
    MAX_SOAP_ROOTS,
    SOAP_ROOT_PATHS,
    SoapOperation,
    SoapService,
    build_findings,
    classify_operation,
    looks_like_wsdl,
    parse_wsdl,
    service_names_from_listing,
    soap_root_candidates,
    wsdl_urls_from_listing,
    soap_root_candidates,
    wsdl_candidates,
)

# XFire 服务列表页的真实形态：注意它是以 404 状态码返回的，正文才是列表。
XFIRE_LISTING = (
    "<?xml version='1.0' encoding='UTF-8'?><!DOCTYPE html PUBLIC "
    '"-//W3C//DTD XHTML 1.0 Strict//EN" '
    '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd"><html><head>'
    "<title>XFire Services</title></head><body><p /><p>Available Services:</p><ul>"
    '<li>HrChangeInfoService <a href="http://host:8888//services/HrChangeInfoService?wsdl">'
    "[wsdl]</a></li>"
    '<li>HrInfoservice <a href="http://host:8888//services/HrInfoservice?wsdl">'
    "[wsdl]</a></li>"
    '<li>ProcessService <a href="http://host:8888//services/ProcessService?wsdl">'
    "[wsdl]</a></li>"
    "</ul></body></html>"
)

WSDL_TEXT = """<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions targetNamespace="http://example.com/HrService"
  xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema"
  xmlns:wsdlsoap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:types>
    <xsd:schema targetNamespace="http://example.com/HrService">
      <xsd:element name="createUser">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="in0" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="createUserResponse">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="out" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="initSql">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="sql" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="getSysEtoken">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="in0" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
      <xsd:element name="getAllUser">
        <xsd:complexType><xsd:sequence>
          <xsd:element name="in0" type="xsd:string"/>
          <xsd:element name="in1" type="xsd:string"/>
        </xsd:sequence></xsd:complexType>
      </xsd:element>
    </xsd:schema>
  </wsdl:types>
  <wsdl:service name="HrService">
    <wsdl:port><wsdlsoap:address location="http://host:8888/services/HrService"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>
"""

HTML_404 = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">'
    "<html><head><title>404</title></head><body>Not Found</body></html>"
)


class TestLooksLikeWsdl:
    def test_recognises_real_wsdl(self):
        assert looks_like_wsdl(WSDL_TEXT) is True

    def test_rejects_html_error_page(self):
        assert looks_like_wsdl(HTML_404) is False

    def test_rejects_empty(self):
        assert looks_like_wsdl("") is False

    def test_rejects_xfire_listing_page(self):
        # 列表页不是 WSDL，不能混淆，否则会把列表当服务解析
        assert looks_like_wsdl(XFIRE_LISTING) is False


class TestParseWsdl:
    def test_extracts_namespace(self):
        assert parse_wsdl(WSDL_TEXT).namespace == "http://example.com/HrService"

    def test_extracts_address(self):
        assert parse_wsdl(WSDL_TEXT).url == "http://host:8888/services/HrService"

    def test_skips_response_elements(self):
        names = parse_wsdl(WSDL_TEXT).operation_names
        assert "createUser" in names
        assert "createUserResponse" not in names

    def test_extracts_parameter_names(self):
        ops = {op.name: op.params for op in parse_wsdl(WSDL_TEXT).operations}
        assert ops["initSql"] == ("sql",)
        assert ops["getAllUser"] == ("in0", "in1")

    def test_signature_rendering(self):
        ops = {op.name: op.signature for op in parse_wsdl(WSDL_TEXT).operations}
        assert ops["initSql"] == "initSql(sql)"

    def test_empty_text_yields_no_operations(self):
        assert parse_wsdl("").operations == []


class TestClassifyOperation:
    @pytest.mark.parametrize(
        "name,expected_category",
        [
            ("initSql", "sql_execution"),
            ("isExecuteSql", "sql_execution"),
            ("initExecuteSql", "sql_execution"),
            ("createUser", "data_write"),
            ("removeUser", "data_write"),
            ("batchUpdate", "data_write"),
            ("updateHolidays", "data_write"),
            ("getSysEtoken", "token_disclosure"),
            ("getUserEtoken", "token_disclosure"),
            ("checkLogonUser", "credential_oracle"),
            ("validateUserId", "credential_oracle"),
            ("isUserName", "credential_oracle"),
            ("getAllUser", "data_read"),
            ("getHrInfo", "data_read"),
        ],
    )
    def test_category(self, name, expected_category):
        verdict = classify_operation(name)
        assert verdict is not None
        assert verdict[0] == expected_category

    def test_sql_execution_is_critical(self):
        assert classify_operation("initSql")[1] == "critical"

    def test_data_write_is_high(self):
        assert classify_operation("createUser")[1] == "high"

    def test_unknown_operation_has_no_verdict(self):
        assert classify_operation("ping") is None

    def test_lowercase_lookalike_not_misclassified_as_sql(self):
        # "results" 里含 "sql" 字样但不能被判成 SQL 执行
        assert classify_operation("results") is None


class TestServiceNamesFromListing:
    def test_parses_xfire_listing(self):
        names = service_names_from_listing(XFIRE_LISTING, "http://host:8888")
        assert {"HrChangeInfoService", "HrInfoservice", "ProcessService"} <= names

    def test_ignores_unrelated_html(self):
        assert service_names_from_listing(HTML_404, "http://host:8888") == set()

    def test_parses_aggregate_wsdl_service_elements(self):
        names = service_names_from_listing(WSDL_TEXT, "http://host")
        assert "HrService" in names


class TestBuildFindings:
    def test_exposure_finding_is_medium(self):
        findings = build_findings(parse_wsdl(WSDL_TEXT))
        exposure = [f for f in findings if f.kind == "soap_endpoint_exposed"]
        assert len(exposure) == 1
        assert exposure[0].severity == "medium"

    def test_sql_execution_finding_present_and_critical(self):
        findings = build_findings(parse_wsdl(WSDL_TEXT))
        sql = [f for f in findings if f.kind == "soap_sql_execution"]
        assert len(sql) == 1
        assert sql[0].severity == "critical"
        assert "initSql" in sql[0].evidence

    def test_token_and_write_findings_present(self):
        kinds = {f.kind for f in build_findings(parse_wsdl(WSDL_TEXT))}
        assert "soap_token_disclosure" in kinds
        assert "soap_data_write" in kinds

    def test_no_findings_for_empty_service(self):
        assert build_findings(parse_wsdl("")) == []

    def test_finding_url_points_at_service_not_wsdl_suffix(self):
        for finding in build_findings(parse_wsdl(WSDL_TEXT)):
            assert not finding.url.endswith("?wsdl")


class TestCandidateBuilders:
    def test_root_candidates_are_absolute_same_origin(self):
        roots = soap_root_candidates("http://host:8888/app/login.jsp")
        assert roots
        assert all(r.startswith("http://host:8888/") for r in roots)

    def test_root_candidates_cover_xfire_and_axis(self):
        joined = " ".join(SOAP_ROOT_PATHS).lower()
        assert "xfireservlet" in joined
        assert "axis" in joined
        assert "/services" in joined

    def test_wsdl_candidates_strip_existing_query(self):
        urls = wsdl_candidates("http://host", "http://host/services/Svc?a=1")
        assert urls == ["http://host/services/Svc?wsdl"]

    def test_wsdl_candidates_keep_scheme_and_host(self):
        urls = wsdl_candidates("https://host:8443/x", "https://host:8443/services/Svc")
        assert urls[0].startswith("https://host:8443/services/Svc")


class TestNoSiteSpecificStrings:
    """硬约束：模块里不能出现任何具体站点的特征串。"""

    def test_module_has_no_target_specific_literals(self):
        import rotor_goddess.soap as mod

        source = open(mod.__file__, encoding="utf-8").read().lower()
        # 站点标记不得出现在输出里。字面量拆开拼接，避免本文件自身成为泄露点。
        for marker in ("zs" + "ins", "hcm" + ".", "see" + "pln",
                       "hj" + "soft", "hj" + "sj", "hr" + "changeinfo"):
            assert marker not in source, f"模块里出现了站点特征串: {marker}"


class TestOperationNamesNotTruncated:
    """RG-SOAP-002：evidence 里的方法清单不许静默截断。

    回归来源：target-2站点 9 个服务共 119 个方法，旧实现每条 finding 只列 12 个，
    报告里实际只出现 79 个名字，剩下 40 个在报告里完全查不到，
    导致「照报告做人工测试」漏方法。
    """

    def _service(self, n: int) -> SoapService:
        ops = [SoapOperation(name=f"method{i:02d}", params=("in0",)) for i in range(n)]
        return SoapService(url="http://t.test/services/Big", namespace="http://t.test/Big", operations=ops)

    def test_23_methods_all_listed(self) -> None:
        findings = build_findings(self._service(23))
        exposed = [f for f in findings if f.kind == "soap_endpoint_exposed"][0]
        for i in range(23):
            assert f"method{i:02d}" in exposed.evidence

    def test_beyond_cap_states_how_many_hidden(self) -> None:
        n = MAX_OPERATIONS_IN_EVIDENCE + 7
        findings = build_findings(self._service(n))
        exposed = [f for f in findings if f.kind == "soap_endpoint_exposed"][0]
        assert f"另有 7 个未列出" in exposed.evidence
        assert f"暴露 {n} 个方法" in exposed.evidence

    def test_declared_count_matches_actual(self) -> None:
        findings = build_findings(self._service(19))
        exposed = [f for f in findings if f.kind == "soap_endpoint_exposed"][0]
        listed = exposed.evidence.count("method")
        assert listed == 19
        assert "暴露 19 个方法" in exposed.evidence


class TestSoapGeneralisation:
    """RG-SOAP-003：SOAP 发现不能只对一家厂商成立。

    回归来源：v1.3.5 的 SOAP 模块只在target-2（XFire）上验证过。换个站就全瞎：

    * 根路径只试域名根，而 CXF 部署在应用上下文下（``/<app>/webservice/``）
    * 列举页只认 ``/services/<name>`` 形态，CXF 的 ``porttypename`` + ``?wsdl`` 链接认不出
    * ``parse_wsdl`` 只吃 ``<xsd:element>``，CXF 的 WSDL 没有 ``<wsdl:types>``，
      方法只写在 ``<wsdl:portType>`` 里 → 解析出 0 个方法，整片服务面被判成"不存在"
    """

    # 真实 CXF 列举页（ydapp 线上原样，仅截断）
    CXF_LISTING = (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">'
        '<HTML><HEAD><title>CXF - Service list</title></HEAD><body>'
        '<span class="heading">Available SOAP services:</span><br/>'
        '<table><tr><td><span class="porttypename">MobileService</span><ul>'
        "<li>updateTaskState</li><li>SaveNewTask</li></ul></td>"
        '<td><span class="field">Endpoint address:</span> '
        '<span class="value">http://app.example:80/app/webservice/mobileService</span><br/>'
        '<span class="field">WSDL :</span> '
        '<a href="http://app.example:80/app/webservice/mobileService?wsdl">'
        "{http://webservice.com}mobileService</a></td></tr></table></body></HTML>"
    )

    # 真实 CXF WSDL 骨架：没有 <wsdl:types>，方法只在 portType 里
    CXF_WSDL = (
        "<?xml version='1.0' encoding='UTF-8'?>"
        '<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
        'xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" '
        'xmlns:tns="http://www.webservice.com" name="RequestModelService">'
        '<wsdl:service name="MobileService">'
        '<wsdl:port binding="tns:MobileServicePort" name="mobileService">'
        '<soap:address location="http://app.example:80/app/webservice/mobileService"/>'
        "</wsdl:port></wsdl:service>"
        '<wsdl:portType name="MobileService">'
        '<wsdl:operation name="updateTaskState">'
        '<wsdl:input message="tns:updateTaskState" name="updateTaskState"/>'
        '<wsdl:output message="tns:updateTaskStateResponse" name="updateTaskStateResponse"/>'
        "</wsdl:operation>"
        '<wsdl:operation name="SaveNewTask">'
        '<wsdl:input message="tns:SaveNewTask" name="SaveNewTask"/>'
        "</wsdl:operation>"
        "</wsdl:portType></wsdl:definitions>"
    )

    def test_root_candidates_include_app_context(self) -> None:
        """根路径必须同时给出「域名根」和「应用上下文下」两种形态。"""
        base = "https://app.example/zs_mobile_Survey/"
        cands = soap_root_candidates(base)
        assert "https://app.example/services/" in cands
        assert "https://app.example/zs_mobile_Survey/webservice/" in cands
        assert "https://app.example/webservice/" in cands

    def test_root_candidates_dedup_and_bounded(self) -> None:
        cands = soap_root_candidates("https://app.example/")
        assert len(cands) == len(set(cands))
        assert len(cands) <= MAX_SOAP_ROOTS

    def test_webservice_root_path_present(self) -> None:
        assert "/webservice/" in SOAP_ROOT_PATHS

    def test_listing_yields_wsdl_urls(self) -> None:
        urls = wsdl_urls_from_listing(self.CXF_LISTING, "https://app.example/app/webservice/")
        assert any(u.endswith("/app/webservice/mobileService?wsdl") for u in urls)
        # https 页面里出现的 http 链接要补一份 https 变体
        assert any(u.startswith("https://") and u.endswith("?wsdl") for u in urls)

    def test_listing_yields_service_names(self) -> None:
        names = service_names_from_listing(self.CXF_LISTING, "https://app.example/app/webservice/")
        assert "MobileService" in names
        assert "mobileService" in names

    def test_parse_porttype_only_wsdl(self) -> None:
        """没有 <wsdl:types> 的 CXF WSDL 也要能解析出方法。"""
        service = parse_wsdl(self.CXF_WSDL, "http://app.example/app/webservice/mobileService")
        assert set(service.operation_names) == {"updateTaskState", "SaveNewTask"}

    def test_porttype_operation_is_classified(self) -> None:
        assert classify_operation("updateTaskState") is not None
        assert classify_operation("SaveNewTask") is not None

    def test_porttype_does_not_duplicate_typed_wsdl(self) -> None:
        """既有 types 又有 portType 的 WSDL 不能出现重复方法。"""
        wsdl = (
            '<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
            '<wsdl:types><xsd:schema><xsd:element name="getChangeUsers">'
            "<xsd:complexType><xsd:sequence>"
            '<xsd:element name="in0" type="xsd:string"/>'
            "</xsd:sequence></xsd:complexType></xsd:element></xsd:schema></wsdl:types>"
            '<wsdl:portType name="P"><wsdl:operation name="getChangeUsers">'
            '<wsdl:input message="tns:getChangeUsers"/></wsdl:operation></wsdl:portType>'
            "</wsdl:definitions>"
        )
        service = parse_wsdl(wsdl, "http://x.test/services/A")
        assert [op.name for op in service.operations].count("getChangeUsers") == 1
        assert service.operations[0].params == ("in0",)
