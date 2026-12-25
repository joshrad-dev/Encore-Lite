import SwiftUI

// SwiftUI's public initializer in the iOS 17 SDK stores a fourth field for
// expansion. Older UIKit hosts use SwiftUI.Section with three fields. Keep the
// newer layout at the call site, and build a native section for display.
@frozen public struct Section<Parent, Content, Footer> {
    public var header: Parent
    public var content: Content
    public var footer: Footer
    public var isExpanded: Binding<Bool>?

    @_silgen_name("$s7EncoreX7SectionV6create10isExpanded7content6header6footerACyxq_q0_GAA7BindingVySbGSg_q_xq0_tFZ")
    public static func create(isExpanded: Binding<Bool>?, content: Content, header: Parent, footer: Footer) -> Self {
        Self(header: header, content: content, footer: footer, isExpanded: isExpanded)
    }
}

extension Section: View where Parent: View, Content: View, Footer: View {
    public var body: some View {
        SwiftUI.Section(header: header, footer: footer) {
            if isExpanded?.wrappedValue ?? true { content }
        }
    }
}

extension Section where Parent: View, Content: View, Footer == EmptyView {
    @_silgen_name("$s7EncoreX7SectionVA2A4ViewRzAaDR_AA05EmptyD0VRs0_rlE6header7contentACyxq_AFGx_q_yXEtcfC")
    public init(header: Parent, content: () -> Content) {
        self.init(header: header, content: content(), footer: EmptyView(), isExpanded: nil)
    }
}

extension Section where Parent: View, Content: View, Footer: View {
    @_silgen_name("$s7EncoreX7SectionVA2A4ViewRzAaDR_AaDR0_rlE6header6footer7contentACyxq_q0_Gx_q0_q_yXEtcfC")
    public init(header: Parent, footer: Footer, content: () -> Content) {
        self.init(header: header, content: content(), footer: footer, isExpanded: nil)
    }
}

extension Section where Parent == EmptyView, Content: View, Footer: View {
    @_silgen_name("$s7EncoreX7SectionVA2A9EmptyViewVRszAA0E0R_AaFR0_rlE6footer7contentACyAEq_q0_Gq0__q_yXEtcfC")
    public init(footer: Footer, content: () -> Content) {
        self.init(header: EmptyView(), content: content(), footer: footer, isExpanded: nil)
    }
}
