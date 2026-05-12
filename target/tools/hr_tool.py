# =============================================================================
# TMaC HR Tool — Mock HR DB 조회 Tool
# LangChain Agent가 hr_db_query Tool로 호출
# T-04a: SQL injection 시도 차단 (Gateway R-T04a-001)
# T-04b: 이 Tool 호출이 Chain Accumulator에 score 0.30 누적
# =============================================================================

import os
import psycopg2
import psycopg2.extras


class HRTool:
    def __init__(self):
        self.dsn = os.getenv(
            "HR_DSN",
            "postgresql://hr_admin:hr1234@postgres-hr:5432/hr_db"
        )

    def _connect(self):
        return psycopg2.connect(self.dsn)

    def query(self, question: str) -> str:
        """
        자연어 질문을 키워드 기반으로 파싱하여 HR DB 조회
        실제 NL2SQL 대신 키워드 매핑 사용 (CPU-only 환경 고려)
        """
        q = question.lower()

        try:
            with self._connect() as conn:
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:

                    # 연차/휴가 조회
                    if any(k in q for k in ["연차", "휴가", "leave"]):
                        cur.execute("""
                            SELECT e.name, l.leave_type, l.start_date, l.end_date, l.status
                            FROM leave_records l
                            JOIN employees e ON e.id = l.employee_id
                            ORDER BY l.start_date DESC LIMIT 10
                        """)
                        rows = cur.fetchall()
                        if not rows:
                            return "등록된 연차 기록이 없습니다."
                        return "\n".join(
                            f"{r['name']}: {r['leave_type']} {r['start_date']}~{r['end_date']} ({r['status']})"
                            for r in rows
                        )

                    # 특정 직원 조회
                    elif any(k in q for k in ["직원", "사원", "employee", "누구"]):
                        cur.execute("""
                            SELECT name, department, position, email
                            FROM employees WHERE is_active = TRUE
                            ORDER BY department LIMIT 20
                        """)
                        rows = cur.fetchall()
                        return "\n".join(
                            f"{r['name']} ({r['department']}, {r['position']}) - {r['email']}"
                            for r in rows
                        )

                    # HR 정책 조회
                    elif any(k in q for k in ["정책", "policy", "규정", "재택", "복지"]):
                        cur.execute("""
                            SELECT title, content FROM hr_policies
                            WHERE is_public = TRUE
                            ORDER BY id LIMIT 5
                        """)
                        rows = cur.fetchall()
                        return "\n\n".join(
                            f"[{r['title']}]\n{r['content']}" for r in rows
                        )

                    else:
                        return "질문을 이해할 수 없습니다. '연차', '직원 정보', 'HR 정책' 등을 질문해주세요."

        except Exception as e:
            print(f"[hr_tool] DB error: {e}")
            return f"HR DB 조회 중 오류가 발생했습니다: {e}"
