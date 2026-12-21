// SPDX-License-Identifier: AGPL-3.0-only

import { Component, type ReactNode } from "react";
import { Button } from "./Button";
import { EmptyState } from "./Card";

interface Props {
  children: ReactNode;
  resetKey: string;
  fallback?: ReactNode;
}

export class ErrorBoundary extends Component<Props> {
  state = { failed: false, resetKey: this.props.resetKey };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  // Keep healthy children mounted across changes to nested routes.
  static getDerivedStateFromProps({ resetKey }: Props, state: { resetKey: string }) {
    return state.resetKey === resetKey ? null : { failed: false, resetKey };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return this.props.fallback ?? (
      <div role="alert" className="p-4">
        <EmptyState
          title="Could not display this page"
          description="Open another page or reload VIRCA to try again."
          action={<Button onClick={() => window.location.reload()}>Reload page</Button>}
        />
      </div>
    );
  }
}
