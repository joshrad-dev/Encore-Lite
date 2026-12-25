import SwiftUI

// Up to release 0.4.3 the Section with iOS 17's fourth field (shims/subviews/Section.swift) has no counterparts of these two initializers. SwiftUI's
// own ones on iOS 16 leave that field unset. Same fields in the same order, so what they return fits Encore's type.
@frozen public struct Section<Parent, Content, Footer> {
    public var header: Parent
    public var content: Content
    public var footer: Footer
    public var isExpanded: Binding<Bool>?
}

extension Section where Parent: View, Content: View, Footer: View {
    @_silgen_name("$s7EncoreX7SectionVA2A4ViewRzAaDR_AaDR0_rlE6header6footer7contentACyxq_q0_Gx_q0_q_yXEtcfC")
    public init(header: Parent, footer: Footer, content: () -> Content) {
        self.header = header; self.content = content(); self.footer = footer; isExpanded = nil
    }
}

extension Section where Parent == EmptyView, Content: View, Footer: View {
    @_silgen_name("$s7EncoreX7SectionVA2A9EmptyViewVRszAA0E0R_AaFR0_rlE6footer7contentACyAEq_q0_Gq0__q_yXEtcfC")
    public init(footer: Footer, content: () -> Content) {
        header = EmptyView(); self.content = content(); self.footer = footer; isExpanded = nil
    }
}
