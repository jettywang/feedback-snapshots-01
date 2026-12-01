% evidence_rows = locals().get('query_evidence') or []
% if evidence_rows:
<div class="results-options-container">
    <div class="header-box">Compatible Query Evidence</div>
    <div class="selection-box">
        <table width=100% class="query-evidence-table">
            <tr>
                <th align="left">Profile</th>
                <th align="left">Artifact</th>
                <th align="left">Database / Table</th>
                <th align="left">Observed columns</th>
                <th align="left">Adopted query</th>
                <th align="left">Outcome</th>
                <th align="left">Rows (kept)</th>
            </tr>
            % for ev in evidence_rows:
            <tr class="results-row">
                <td>{{ev.get('profile')}}</td>
                <td>{{ev.get('artifact_name')}}</td>
                <td>{{ev.get('database')}}{{(' / ' + ev.get('table')) if ev.get('table') else ''}}</td>
                <td>
                    % columns = ev.get('observed_columns') or []
                    % if columns:
                        {{', '.join(columns)}}
                    % else:
                        <em>not observed</em>
                    % end
                </td>
                <td>
                    % if ev.get('adopted_version') is not None:
                        v{{ev.get('adopted_version')}}
                        % if ev.get('compatible_version') not in (None, ev.get('adopted_version')):
                            (fell back from v{{ev.get('compatible_version')}})
                        % end
                    % else:
                        <em>no query ran</em>
                    % end
                    % if ev.get('reason'):
                        <div class="query-evidence-reason">{{ev.get('reason')}}</div>
                    % end
                </td>
                <td>{{ev.get('outcome')}}</td>
                <td>
                    % if ev.get('row_count') is None:
                        &ndash;
                    % else:
                        {{ev.get('row_count')}} ({{ev.get('result_count')}})
                    % end
                </td>
            </tr>
            % end
        </table>
    </div>
</div>
% end
