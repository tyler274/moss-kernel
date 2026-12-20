use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, ItemFn, Path, parse_macro_input};

#[proc_macro_attribute]
pub fn ktest(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as ItemFn);

    // Parse the list of variables the user wanted to print.

    TokenStream::from(quote! {
        crate::ktest_impl! {
            #item
        }
    })
}

/// Derives `libkernel_core::pod::Pod` for a concrete struct with a stable layout
/// (`#[repr(C)]`, `#[repr(transparent)]`, or `#[repr(C, packed)]`), no padding
/// bytes, and all `Pod` fields.
///
/// The generated `unsafe impl Pod` includes compile-time assertions verifying
/// that every field implements `Pod` (no invalid bit patterns or interior
/// mutability) and that `size_of::<Self>()` equals the sum of field sizes (no
/// internal or trailing padding).
///
/// Use `#[pod(crate = path::to::libkernel_core)]` to override the default
/// `::libkernel_core` crate path (for example `#[pod(crate = crate)]` inside
/// `libkernel-core` itself or `#[pod(crate = libkernel)]` in the kernel).
#[proc_macro_derive(Pod, attributes(pod))]
pub fn derive_pod(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_derive_pod(input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand_derive_pod(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    let ident = &input.ident;

    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "#[derive(Pod)] currently supports concrete (non-generic) structs only",
        ));
    }

    let mut crate_path: Path = syn::parse_quote!(::libkernel_core);
    let mut has_valid_repr = false;

    for attr in &input.attrs {
        if attr.path().is_ident("repr") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("C") || meta.path.is_ident("transparent") {
                    has_valid_repr = true;
                }
                if meta.input.peek(syn::token::Paren) {
                    let _content;
                    syn::parenthesized!(_content in meta.input);
                    let _ = _content.parse::<proc_macro2::TokenStream>()?;
                }
                Ok(())
            })?;
        } else if attr.path().is_ident("pod") {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("crate") {
                    crate_path = meta.value()?.parse::<Path>()?;
                    Ok(())
                } else {
                    Err(meta.error("unsupported #[pod(...)] attribute; expected `crate = <path>`"))
                }
            })?;
        }
    }

    if !has_valid_repr {
        return Err(syn::Error::new_spanned(
            ident,
            "#[derive(Pod)] requires #[repr(C)], #[repr(transparent)], or #[repr(C, packed)]",
        ));
    }

    let fields = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(f) => f.named.iter().map(|field| &field.ty).collect::<Vec<_>>(),
            Fields::Unnamed(f) => f.unnamed.iter().map(|field| &field.ty).collect::<Vec<_>>(),
            Fields::Unit => Vec::new(),
        },
        Data::Enum(_) | Data::Union(_) => {
            return Err(syn::Error::new_spanned(
                ident,
                "#[derive(Pod)] can only be derived for structs",
            ));
        }
    };

    let field_pod_checks = fields.iter().map(|ty| {
        quote! { __assert_field_pod::<#ty>(); }
    });
    let field_sizes = fields.iter().map(|ty| {
        quote! { ::core::mem::size_of::<#ty>() }
    });

    Ok(quote! {
        const _: () = {
            const fn __assert_field_pod<__T: #crate_path::pod::Pod>() {}
            #(#field_pod_checks)*

            let __field_sum: usize = 0usize #(+ #field_sizes)*;
            assert!(
                ::core::mem::size_of::<#ident>() == __field_sum,
                "#[derive(Pod)] struct must not contain padding bytes"
            );
        };

        // SAFETY: The macro verified a stable layout (`#[repr(C)]` or
        // `#[repr(transparent)]`), and the const block above proved that every
        // field implements `Pod` (valid for all bit patterns, no interior
        // mutability) and that `size_of::<Self>()` equals the sum of field sizes
        // (zero internal or trailing padding).
        unsafe impl #crate_path::pod::Pod for #ident {}
    })
}
